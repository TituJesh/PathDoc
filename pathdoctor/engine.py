"""Orchestration, hard per-check deadlines and conservative reasoning."""

import json
import platform
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone

from . import __version__
from .models import CheckResult, Confidence, Finding, Report, Request, Status
from .probes import endpoint, safe_target


def now():
    return datetime.now(timezone.utc)


def run_check(category: str, request: Request) -> CheckResult:
    started = now()
    start = time.monotonic()
    host, port = endpoint(request)
    destination = safe_target(host, port)
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "pathdoctor._worker"],
            input=json.dumps({"category": category, "request": request.model_dump()}),
            capture_output=True, text=True, timeout=request.timeout, check=False,
        )
        if completed.returncode != 0 or len(completed.stdout) > 65536:
            raise ValueError("worker failed")
        payload = json.loads(completed.stdout)
        if not isinstance(payload, dict):
            raise ValueError("invalid worker response")
    except subprocess.TimeoutExpired:
        payload = {"status": "UNKNOWN", "error_category": "timeout", "explanation": "The check exceeded its time budget and its worker was terminated.", "limitations": ["No conclusion can be drawn from a timed-out check."]}
    except (OSError, ValueError, json.JSONDecodeError):
        payload = {"status": "UNKNOWN", "error_category": "worker_error", "explanation": "The diagnostic worker could not complete."}
    allowed = {k: payload[k] for k in ("status", "observed", "error_category", "explanation", "limitations", "suggested_next_steps") if k in payload}
    if allowed.get("status") in ("FAIL", "UNKNOWN", "WARNING") and not allowed.get("suggested_next_steps"):
        allowed["suggested_next_steps"] = ["Review this observation and repeat from the application's source environment if appropriate."]
    try:
        return CheckResult(check_id=category, category=category, target=destination, started_at=started, completed_at=now(), duration_ms=round((time.monotonic() - start) * 1000, 3), evidence=[f"check:{category}"], **allowed)
    except (ValueError, TypeError):
        return CheckResult(check_id=category, category=category, target=destination, started_at=started, completed_at=now(), duration_ms=round((time.monotonic() - start) * 1000, 3), status=Status.UNKNOWN, error_category="invalid_worker_response", explanation="The diagnostic worker returned an invalid result.")


def reason(checks: list[CheckResult]) -> list[Finding]:
    result = []
    by_category = {check.category: check for check in checks}
    dns = by_category.get("dns")
    tcp = by_category.get("tcp")
    if dns and tcp and dns.status == Status.PASS and tcp.status == Status.FAIL and tcp.error_category != "resolution_error":
        result.append(Finding(classification=Confidence.POSSIBLE, summary="DNS returned an address, but a separate TCP check failed; routing, filtering, service availability or destination configuration may need investigation.", evidence_check_ids=[dns.check_id, tcp.check_id], reasoning="The checks are independent and may use different addresses or paths; their results do not identify the cause."))
    for check in checks:
        if check.category == "tcp" and check.status == Status.PASS:
            result.append(Finding(classification=Confidence.CONFIRMED, summary="A TCP connection was established from the local environment.", evidence_check_ids=[check.check_id], reasoning="A connection attempt reported success."))
        elif check.category == "tcp" and check.status == Status.FAIL and check.error_category == "resolution_error":
            result.append(Finding(classification=Confidence.CONFIRMED, summary="The TCP check reported a name-resolution error; service reachability remains unknown.", evidence_check_ids=[check.check_id], reasoning="The separate TCP check could not resolve the target; DNS results can differ between checks."))
        elif check.category == "tcp" and check.error_category == "connection_refused":
            result.append(Finding(classification=Confidence.CONFIRMED, summary="A TCP connection attempt was refused.", evidence_check_ids=[check.check_id], reasoning="The local socket reported a refusal; this does not establish which component refused it."))
        elif check.category == "tls" and check.error_category == "certificate_validation_failed":
            result.append(Finding(classification=Confidence.CONFIRMED, summary="TLS certificate validation failed.", evidence_check_ids=[check.check_id], reasoning="The TLS library reported a certificate verification error; its precise cause is not asserted."))
        elif check.category == "tcp" and check.status == Status.FAIL and not (dns and dns.status == Status.PASS):
            result.append(Finding(classification=Confidence.POSSIBLE, summary="Routing, filtering, service availability or destination configuration may need investigation.", evidence_check_ids=[check.check_id], reasoning="A TCP attempt failed, which does not by itself identify the cause."))
    if not result:
        result.append(Finding(classification=Confidence.UNKNOWN, summary="The available observations do not establish a root cause.", evidence_check_ids=[c.check_id for c in checks], reasoning="No rule has sufficient direct evidence for a more specific finding."))
    return result


def diagnose(request: Request, *, should_cancel=None) -> Report:
    start = time.monotonic()
    timestamp = now()
    host, port = endpoint(request)
    categories = ["dns", "tcp"]
    if request.tls or request.target.lower().startswith("https://"):
        categories.append("tls")
    if request.target.lower().startswith(("http://", "https://")):
        categories.append("http")
    checks = []
    for category in categories:
        if should_cancel is not None and should_cancel():
            break
        checks.append(run_check(category, request))
    statuses = {c.status for c in checks}
    if Status.FAIL in statuses:
        overall = Status.FAIL
    elif Status.UNKNOWN in statuses or Status.WARNING in statuses or Status.SKIPPED in statuses:
        overall = Status.WARNING
    elif len(checks) != len(categories):
        overall = Status.WARNING
    else:
        overall = Status.PASS
    actions = []
    if any(c.status != Status.PASS for c in checks):
        actions.append("Review failed or inconclusive checks and their limitations; repeat from the application's actual source environment.")
    return Report(pathdoctor_version=__version__, diagnostic_id=str(uuid.uuid4()), timestamp=timestamp, environment=f"{platform.system()} {platform.release()}", source="local process", destination=safe_target(host, port), overall_status=overall, checks=checks, findings=reason(checks), unavailable_checks=[c.check_id for c in checks if c.status in (Status.UNKNOWN, Status.SKIPPED)], recommended_next_actions=actions, duration_ms=round((time.monotonic() - start) * 1000, 3))
