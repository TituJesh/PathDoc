"""Docker adapter: bounded SDK operations and source-attributed reports."""

import ipaddress
import json
import platform
import re
import subprocess
import sys
import time
import uuid
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from . import __version__
from .engine import now, run_check
from .models import CheckResult, Confidence, Finding, Report, Request, Status
from .probes import safe_target


class Attempt(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: str
    family: Literal["IPv4", "IPv6"]
    result: Literal["connected", "timeout", "connection_refused", "network_unreachable", "host_unreachable", "socket_error"]
    duration_ms: float = Field(ge=0, le=30000, allow_inf_nan=False)

    @field_validator("address")
    @classmethod
    def valid_address(cls, value):
        return str(ipaddress.ip_address(value))


class ContainerDns(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["PASS", "FAIL", "UNKNOWN"]
    addresses: list[str] = Field(max_length=4)
    duration_ms: float = Field(ge=0, le=30000, allow_inf_nan=False)
    error: Literal["resolution_error"] | None = None
    resolver_file_status: Literal["read", "unavailable"] = "unavailable"
    nameservers: list[str] = Field(default_factory=list, max_length=8)

    @field_validator("addresses", "nameservers")
    @classmethod
    def valid_addresses(cls, values):
        return [str(ipaddress.ip_address(value)) for value in values]

    @model_validator(mode="after")
    def consistent(self):
        if (self.status == "PASS") != bool(self.addresses):
            raise ValueError("inconsistent DNS result")
        if self.status == "PASS" and self.error is not None:
            raise ValueError("successful DNS result cannot have an error")
        return self


class ContainerTcp(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["PASS", "FAIL", "UNKNOWN", "SKIPPED"]
    attempts: list[Attempt] = Field(max_length=4)
    duration_ms: float = Field(ge=0, le=30000, allow_inf_nan=False)
    error: Literal["timeout", "connection_refused", "network_unreachable", "host_unreachable", "socket_error"] | None = None

    @model_validator(mode="after")
    def consistent(self):
        if (self.status == "PASS") != any(a.result == "connected" for a in self.attempts):
            raise ValueError("inconsistent TCP result")
        if self.status == "FAIL" and not self.attempts:
            raise ValueError("failure requires an attempt")
        if self.status == "PASS" and self.error is not None:
            raise ValueError("successful TCP result cannot have an error")
        if self.status == "SKIPPED" and self.attempts:
            raise ValueError("skipped TCP result cannot contain attempts")
        for attempt in self.attempts:
            if (ipaddress.ip_address(attempt.address).version == 4) != (attempt.family == "IPv4"):
                raise ValueError("address family mismatch")
        return self


class ContainerProbe(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dns: ContainerDns
    tcp: ContainerTcp

    @model_validator(mode="after")
    def consistent(self):
        if self.dns.status != "PASS" and self.tcp.status not in ("SKIPPED", "UNKNOWN"):
            raise ValueError("TCP attempts require successful resolution")
        if any(attempt.address not in self.dns.addresses for attempt in self.tcp.attempts):
            raise ValueError("TCP attempts must use resolved addresses")
        return self


class WebHeaders(BaseModel):
    model_config = ConfigDict(extra="forbid")
    content_type: Literal["application/json", "application/xml", "application/octet-stream", "text/plain", "text/html", "text/xml", "other"] | None = None
    content_length: int | None = Field(default=None, ge=0, le=999999999999)
    retry_after_seconds: int | None = Field(default=None, ge=0, le=999999999999)


class WebResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status_code: int = Field(ge=100, le=599)
    headers: WebHeaders


class WebTls(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["PASS", "FAIL", "SKIPPED"]
    protocol: Literal["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"] | None
    error: Literal["certificate_validation_failed", "tls_error", "timeout", "connection_refused", "resolution_error", "connection_error", "unsafe_redirect"] | None

    @model_validator(mode="after")
    def consistent(self):
        if self.status == "PASS" and (self.protocol is None or self.error is not None):
            raise ValueError("invalid TLS success")
        if self.status == "FAIL" and (self.error is None or self.protocol is not None):
            raise ValueError("invalid TLS failure")
        if self.status == "SKIPPED" and (self.error is not None or self.protocol is not None):
            raise ValueError("invalid skipped TLS result")
        return self


class WebHttp(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["PASS", "WARNING", "FAIL"]
    error: Literal["certificate_validation_failed", "tls_error", "timeout", "connection_refused", "resolution_error", "connection_error", "unsafe_redirect", "redirect_limit"] | None
    responses: list[WebResponse] = Field(max_length=6)

    @model_validator(mode="after")
    def consistent(self):
        if self.status == "PASS" and (self.error is not None or not self.responses or not 200 <= self.responses[-1].status_code < 400):
            raise ValueError("invalid HTTP success")
        if self.status == "FAIL" and self.error is None:
            raise ValueError("HTTP failure requires an error")
        return self


class ContainerWebProbe(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tls: WebTls
    http: WebHttp


def validate_container(name: str):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name):
        raise ValueError("Invalid container name or ID.")
    return name


def docker_operation(action: Literal["list", "inspect", "probe", "webprobe"], *, timeout: float, container: str | None = None, request: Request | None = None):
    if not 0 < timeout <= 30:
        raise ValueError("Invalid timeout.")
    if container is not None:
        validate_container(container)
    payload = {"action": action, "timeout": timeout, "container": container}
    if request is not None:
        if action == "webprobe":
            if not request.target.lower().startswith(("http://", "https://")):
                raise ValueError("Web checks require an HTTP(S) URL.")
            payload["web"] = {"url": request.target, "method": request.method, "timeout": request.timeout, "max_redirects": request.max_redirects}
        else:
            if "://" in request.target or request.port is None:
                raise ValueError("Docker checks require a host and port, not a URL.")
            payload.update(host=request.target.strip("[]"), port=request.port)
    try:
        completed = subprocess.run([sys.executable, "-m", "pathdoctor._docker_worker"], input=json.dumps(payload), text=True, capture_output=True, timeout=timeout, check=False)
        if completed.returncode or len(completed.stdout) > 262144:
            raise ValueError("invalid worker result")
        result = json.loads(completed.stdout)
        if not isinstance(result, dict) or result.get("status") not in ("ok", "error"):
            raise ValueError("invalid worker result")
        return result
    except subprocess.TimeoutExpired:
        return {"status": "error", "error_category": "timeout", "message": "Docker operation timed out. A started in-container process may continue briefly; see limitations."}
    except (OSError, ValueError, json.JSONDecodeError):
        return {"status": "error", "error_category": "worker_error", "message": "Docker worker could not complete."}


def _result(category, target, status, timestamp, *, observed=None, error=None, explanation="", limitations=None, duration=0):
    return CheckResult(check_id=category, category=category.split(".")[-1], target=target, status=status, started_at=timestamp, completed_at=now(), duration_ms=duration, observed=observed or {}, error_category=error, evidence=["check:" + category], explanation=explanation, limitations=limitations or [])


def container_findings(checks):
    by_id = {check.check_id: check for check in checks}
    host_dns, guest_dns = by_id.get("host.dns"), by_id.get("container.dns")
    host_tcp, guest_tcp = by_id.get("host.tcp"), by_id.get("container.tcp")
    findings = []
    if host_dns and guest_dns and host_dns.status == guest_dns.status == Status.PASS:
        host_addrs = set(host_dns.observed.get("system_addresses", []))
        guest_addrs = set(guest_dns.observed.get("system_addresses", []))
        if host_addrs != guest_addrs:
            findings.append(Finding(classification=Confidence.CONFIRMED, summary="The observed host and container address sets differ.", evidence_check_ids=[host_dns.check_id, guest_dns.check_id], reasoning="These independent lookups each report at most four addresses; timing, caching or load balancing may affect the result."))
    if host_dns and guest_dns and host_dns.status == Status.PASS and guest_dns.status == Status.FAIL:
        findings.append(Finding(classification=Confidence.CONFIRMED, summary="Host resolution succeeded while container resolution failed.", evidence_check_ids=[host_dns.check_id, guest_dns.check_id], reasoning="The separate system resolver observations do not establish the cause of the difference."))
    if host_dns and guest_dns and host_dns.status == Status.FAIL and guest_dns.status == Status.PASS:
        findings.append(Finding(classification=Confidence.CONFIRMED, summary="Container resolution succeeded while host resolution failed.", evidence_check_ids=[host_dns.check_id, guest_dns.check_id], reasoning="The separate system resolver observations do not establish the cause of the difference."))
    if host_tcp and guest_tcp and host_tcp.status == Status.PASS and guest_tcp.status == Status.FAIL:
        findings.append(Finding(classification=Confidence.CONFIRMED, summary="Host TCP connected while container TCP attempts failed.", evidence_check_ids=[host_tcp.check_id, guest_tcp.check_id], reasoning="These independent connections can reach different endpoints even if addresses match, especially for loopback; the failure does not identify a root cause."))
    if host_tcp and guest_tcp and host_tcp.status == Status.FAIL and guest_tcp.status == Status.PASS:
        findings.append(Finding(classification=Confidence.CONFIRMED, summary="Container TCP connected while host TCP attempts failed.", evidence_check_ids=[host_tcp.check_id, guest_tcp.check_id], reasoning="These independent connections can reach different endpoints even if addresses match, especially for loopback; the failure does not identify a root cause."))
    if guest_tcp and guest_tcp.status == Status.PASS:
        findings.append(Finding(classification=Confidence.CONFIRMED, summary="A TCP connection was established by the in-container Python probe.", evidence_check_ids=[guest_tcp.check_id], reasoning="The probe's connect call reported success; this does not prove application connectivity."))
    if not findings:
        findings.append(Finding(classification=Confidence.UNKNOWN, summary="The available observations do not establish a root cause.", evidence_check_ids=[c.check_id for c in checks], reasoning="No rule has enough evidence for a more specific conclusion."))
    return findings


def diagnose_container(container: str, request: Request, *, compare: bool = False, should_cancel=None) -> Report:
    validate_container(container)
    if request.target.lower().startswith(("http://", "https://")):
        return diagnose_container_web(container, request, compare=compare, should_cancel=should_cancel)
    if "://" in request.target or request.port is None:
        raise ValueError("Docker checks require a host and port or HTTP(S) URL.")
    started = now()
    start = time.monotonic()
    target = safe_target(request.target.strip("[]"), request.port)
    checks = []
    if compare:
        for category in ("dns", "tcp"):
            if should_cancel is not None and should_cancel():
                raise InterruptedError("diagnostic cancelled")
            local = run_check(category, request)
            limitations = local.limitations + (["Loopback addresses refer to the local machine, not the container."] if category == "tcp" else [])
            checks.append(local.model_copy(update={"check_id": "host." + category, "evidence": ["check:host." + category], "limitations": limitations}))
    if should_cancel is not None and should_cancel():
        raise InterruptedError("diagnostic cancelled")
    container_started = now()
    op_start = time.monotonic()
    result = docker_operation("probe", timeout=request.timeout, container=container, request=request)
    elapsed = round((time.monotonic() - op_start) * 1000, 3)
    info = result.get("container", {})
    if result.get("status") != "ok":
        error = result.get("error_category", "docker_unavailable")
        info_status = Status.WARNING if error == "container_not_running" and info else Status.UNKNOWN
        checks.append(_result("container.info", target, info_status, container_started, observed=info, error=error, explanation=result.get("message", "Container inspection was unavailable."), limitations=["A remote process started before a timeout may continue until its in-container watchdog finishes; immediate termination cannot be guaranteed."], duration=elapsed))
        checks.extend(_result("container." + name, target, Status.SKIPPED, container_started, error=error, explanation="In-container probe was not available.") for name in ("dns", "tcp"))
    else:
        checks.append(_result("container.info", target, Status.PASS, container_started, observed=info, explanation="Container configuration was inspected.", limitations=info.get("limitations", []), duration=elapsed))
        try:
            probe = ContainerProbe.model_validate(result.get("probe"))
        except ValidationError:
            error = result.get("probe", {}).get("error", "invalid_probe_output") if isinstance(result.get("probe"), dict) else "invalid_probe_output"
            if error not in ("timeout", "probe_failed", "output_limit", "exec_failed", "invalid_probe_output"):
                error = "invalid_probe_output"
            checks.extend(_result("container." + name, target, Status.UNKNOWN, container_started, error=error, explanation="In-container probe did not produce a valid observation.") for name in ("dns", "tcp"))
        else:
            checks.append(_result("container.dns", target, Status(probe.dns.status), container_started, observed={"system_addresses": probe.dns.addresses, "resolver": "in-container Python system resolver", "resolver_file_status": probe.dns.resolver_file_status, "resolver_file_nameservers": probe.dns.nameservers}, error=probe.dns.error, explanation="In-container system resolution returned addresses." if probe.dns.status == "PASS" else "In-container system resolution did not return usable addresses.", limitations=["At most four addresses are reported; the application's resolver may behave differently.", "Resolver-file nameservers do not prove which resolvers the application used."], duration=probe.dns.duration_ms))
            checks.append(_result("container.tcp", target, Status(probe.tcp.status), container_started, observed={"attempts": [a.model_dump() for a in probe.tcp.attempts]}, error=probe.tcp.error, explanation="In-container Python TCP connection succeeded." if probe.tcp.status == "PASS" else "In-container TCP connection was not established.", limitations=["The application may use different credentials, network libraries, environment, or connection settings.", "Loopback addresses refer to the container's network namespace, which may differ from the host."], duration=probe.tcp.duration_ms))
    statuses = {c.status for c in checks}
    overall = Status.FAIL if Status.FAIL in statuses else Status.WARNING if statuses.intersection({Status.UNKNOWN, Status.SKIPPED, Status.WARNING}) else Status.PASS
    findings = container_findings(checks)
    missing_permissions = ["The Docker API denied access; the exact missing permission was not identified."] if result.get("error_category") == "permission_denied" else []
    return Report(pathdoctor_version=__version__, diagnostic_id=str(uuid.uuid4()), timestamp=started, environment=f"{platform.system()} {platform.release()} / Docker", source=("local process and " if compare else "") + "container:" + container, destination=target, overall_status=overall, checks=checks, findings=findings, missing_permissions=missing_permissions, unavailable_checks=[c.check_id for c in checks if c.status in (Status.UNKNOWN, Status.SKIPPED)], recommended_next_actions=["Review the observations and limitations; differences do not by themselves prove a root cause."], duration_ms=round((time.monotonic() - start) * 1000, 3))


def diagnose_container_web(container: str, request: Request, *, compare: bool = False, should_cancel=None) -> Report:
    from .probes import endpoint
    validate_container(container)
    if not request.target.lower().startswith(("http://", "https://")):
        raise ValueError("Docker web checks require an HTTP(S) URL.")
    started, start = now(), time.monotonic()
    host, port = endpoint(request)
    target = safe_target(host, port)
    checks = []
    if compare:
        for category in (["tls"] if request.target.lower().startswith("https://") else []) + ["http"]:
            if should_cancel is not None and should_cancel():
                raise InterruptedError("diagnostic cancelled")
            local = run_check(category, request)
            checks.append(local.model_copy(update={"check_id": "host." + category, "evidence": ["check:host." + category], "limitations": local.limitations + ["The host and container can use different network and TLS settings."]}))
    if should_cancel is not None and should_cancel():
        raise InterruptedError("diagnostic cancelled")
    probe_started, op_start = now(), time.monotonic()
    operation = docker_operation("webprobe", timeout=request.timeout, container=container, request=request)
    elapsed = round((time.monotonic()-op_start)*1000, 3)
    info = operation.get("container", {})
    categories = (["tls"] if request.target.lower().startswith("https://") else []) + ["http"]
    limitations = ["The container probe can use different credentials, DNS, trust stores and runtime settings from the application.", "Docker exec can expose URL arguments to privileged Docker or container observers; do not include secrets.", "Responses do not contain bodies, URL paths, queries, cookies or arbitrary headers."]
    if operation.get("status") != "ok":
        error = operation.get("error_category", "docker_unavailable")
        checks.append(_result("container.info", target, Status.UNKNOWN, probe_started, observed=info, error=error, explanation=operation.get("message", "Container inspection was unavailable."), duration=elapsed))
        checks.extend(_result("container." + name, target, Status.SKIPPED, probe_started, error=error, explanation="In-container web probe was not available.", limitations=limitations) for name in categories)
    else:
        checks.append(_result("container.info", target, Status.PASS, probe_started, observed=info, explanation="Container configuration was inspected.", limitations=info.get("limitations", []), duration=elapsed))
        try:
            probe = ContainerWebProbe.model_validate(operation.get("probe"))
            is_https = request.target.lower().startswith("https://")
            if (probe.tls.status == "SKIPPED") == is_https or len(probe.http.responses) > request.max_redirects + 1 or (is_https and probe.tls.status == "FAIL" and probe.http.status == "PASS"):
                raise ValueError("inconsistent probe output")
        except (ValidationError, ValueError):
            raw = operation.get("probe")
            error = raw.get("error") if isinstance(raw, dict) and raw.get("error") in ("timeout", "probe_failed", "output_limit", "exec_failed", "invalid_probe_output") else "invalid_probe_output"
            checks.extend(_result("container." + name, target, Status.UNKNOWN, probe_started, error=error, explanation="In-container web probe did not return a valid observation.", limitations=limitations) for name in categories)
        else:
            if is_https:
                checks.append(_result("container.tls", target, Status(probe.tls.status), probe_started, observed={"protocol": probe.tls.protocol} if probe.tls.protocol else {}, error=probe.tls.error, explanation="In-container TLS handshake and certificate validation succeeded." if probe.tls.status == "PASS" else "In-container TLS could not be established.", limitations=limitations, duration=elapsed))
            checks.append(_result("container.http", target, Status(probe.http.status), probe_started, observed={"responses": [r.model_dump(exclude_none=True) for r in probe.http.responses]}, error=probe.http.error, explanation="In-container HTTP response was received." if probe.http.responses else "In-container HTTP request did not receive a response.", limitations=limitations, duration=elapsed))
    statuses = {c.status for c in checks}
    overall = Status.FAIL if Status.FAIL in statuses else Status.WARNING if statuses.intersection({Status.UNKNOWN, Status.SKIPPED, Status.WARNING}) else Status.PASS
    findings = [Finding(classification=Confidence.UNKNOWN, summary="The available web observations do not by themselves establish a root cause.", evidence_check_ids=[c.check_id for c in checks], reasoning="Host and container checks are independent and may use different endpoints or settings.")]
    missing = ["The Docker API denied access; the exact missing permission was not identified."] if operation.get("error_category") == "permission_denied" else []
    return Report(pathdoctor_version=__version__, diagnostic_id=str(uuid.uuid4()), timestamp=started, environment=f"{platform.system()} {platform.release()} / Docker", source=("local process and " if compare else "") + "container:" + container, destination=target, overall_status=overall, checks=checks, findings=findings, missing_permissions=missing, unavailable_checks=[c.check_id for c in checks if c.status in (Status.UNKNOWN, Status.SKIPPED)], recommended_next_actions=["Review independent observations and the probe's limitations."], duration_ms=round((time.monotonic()-start)*1000, 3))
