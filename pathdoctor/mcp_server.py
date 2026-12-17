"""Local stdio MCP adapter with bounded workers and ephemeral report storage."""

import asyncio
import json
import sys
import time
import uuid
from collections import OrderedDict
from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from . import __version__
from .docker_provider import validate_container
from .aws_models import AWSRequest
from .models import CheckResult, Report, Request


class ToolFailure(BaseModel):
    code: str
    message: str


class ToolResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["1.0"] = "1.0"
    ok: bool
    data: dict[str, Any] | None = None
    error: ToolFailure | None = None
    limitations: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def consistent(self):
        if self.ok and (self.data is None or self.error is not None):
            raise ValueError("successful responses require data and no error")
        if not self.ok and (self.error is None or self.data is not None):
            raise ValueError("failed responses require an error and no data")
        return self


class CheckResponse(ToolResponse):
    data: CheckResult | None = None


class ReportResponse(ToolResponse):
    data: Report | None = None


class Capability(BaseModel):
    status: Literal["available", "unavailable", "unknown", "not_checked"]
    detail: str


class HostnameObservation(BaseModel):
    status: Literal["available", "unavailable"]
    name: str | None
    truncated: bool


class InterfaceAddress(BaseModel):
    address: str
    prefix_length: int


class InterfaceObservation(BaseModel):
    index: int
    name: str
    addresses: list[InterfaceAddress]


class InterfacesObservation(BaseModel):
    status: Literal["available", "unavailable"]
    items: list[InterfaceObservation]
    truncated: bool
    address_status: Literal["available", "unavailable", "unknown"]
    limitations: list[str]


class RouteObservation(BaseModel):
    destination: str | None
    gateway: str | None
    interface_index: int | None
    interface: str | None
    metric: int | None


class RoutesObservation(BaseModel):
    status: Literal["available", "unavailable", "unknown"]
    items: list[RouteObservation]
    truncated: bool
    limitations: list[str]


class ProxiesObservation(BaseModel):
    status: Literal["available", "unknown"]
    configured: dict[str, bool]
    limitations: list[str]


class LocalNetwork(BaseModel):
    hostname: HostnameObservation
    interfaces: InterfacesObservation
    routes: RoutesObservation
    proxies: ProxiesObservation


class LocalEnvironment(BaseModel):
    schema_version: Literal["1.0"]
    required_dependencies: dict[str, Capability]
    checks: dict[str, Capability]
    local_network: LocalNetwork | None = None


class LocalEnvironmentResponse(ToolResponse):
    data: LocalEnvironment | None = None


class DockerNetwork(BaseModel):
    name: str
    ipv4: str | None
    ipv6: str | None
    gateway: str | None
    ipv6_gateway: str | None


class DockerBinding(BaseModel):
    host_ip: str | None
    host_port: int | None


class DockerPort(BaseModel):
    container_port: str
    bindings: list[DockerBinding]


class DockerContainer(BaseModel):
    id: str
    name: str
    state: str
    running: bool
    network_mode: str
    networks: list[DockerNetwork]
    dns_servers_configured: list[str]
    port_mappings: list[DockerPort]
    limitations: list[str]


class DockerInspection(BaseModel):
    status: Literal["ok"]
    container: DockerContainer


class DockerInspectionResponse(ToolResponse):
    data: DockerInspection | None = None


def failure(code: str, message: str) -> ToolResponse:
    return ToolResponse(ok=False, error=ToolFailure(code=code, message=message))


def _typed(response_type, response: ToolResponse):
    try:
        return response_type.model_validate(response.model_dump(mode="json"))
    except ValidationError:
        return response_type(ok=False, error=ToolFailure(code="worker_error", message="The diagnostic worker returned an invalid response."))


class SafeServer(MCPServer):
    """Do not return SDK argument-validation exceptions containing inputs."""

    async def call_tool(self, name, arguments, context=None):
        try:
            return await super().call_tool(name, arguments, context)
        except ToolError:
            raise ToolError("Invalid tool name or arguments. Check the tool schema.") from None
        except Exception:
            raise ToolError("The tool could not complete.") from None


server = SafeServer("PathDoc", version=__version__, log_level="CRITICAL", instructions="Run only authorized, bounded diagnostics. Network checks and Docker exec can have side effects. Reports may contain sensitive infrastructure identifiers.")
PROBE_ANNOTATIONS = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True)
READ_ANNOTATIONS = ToolAnnotations(read_only_hint=True, destructive_hint=False, open_world_hint=False)
MAX_REPORTS = 20
REPORT_TTL_SECONDS = 900
MAX_JSON_BYTES = 131072
MAX_CONCURRENT = 2
_reports: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_active = 0
_active_lock = asyncio.Lock()
_cleanup_tasks: set[asyncio.Task] = set()
HostArg = Annotated[str, Field(min_length=1, max_length=253)]
TargetArg = Annotated[str, Field(min_length=1, max_length=2048)]
ContainerArg = Annotated[str, Field(min_length=1, max_length=128)]
PortArg = Annotated[int, Field(ge=1, le=65535)]
TimeoutArg = Annotated[float, Field(gt=0, le=30, allow_inf_nan=False)]
RedirectArg = Annotated[int, Field(ge=0, le=5)]
RegionArg = Annotated[str, Field(min_length=1, max_length=63)]
InstanceArg = Annotated[str, Field(min_length=1, max_length=19)]
DatabaseArg = Annotated[str, Field(min_length=1, max_length=63)]


def _prune_reports():
    now = time.monotonic()
    for key, (created, _) in list(_reports.items()):
        if now - created >= REPORT_TTL_SECONDS:
            del _reports[key]
    while len(_reports) > MAX_REPORTS:
        _reports.popitem(last=False)


def _save_report(data: dict[str, Any]):
    report = Report.model_validate(data)
    safe = report.model_dump(mode="json")
    if len(json.dumps(safe, ensure_ascii=True).encode("utf-8")) > MAX_JSON_BYTES:
        return
    _prune_reports()
    _reports[report.diagnostic_id] = (time.monotonic(), safe)
    _reports.move_to_end(report.diagnostic_id)
    _prune_reports()


def _make_request(target, port, timeout, *, tls=False, method="HEAD", max_redirects=3):
    try:
        return Request(target=target, port=port, timeout=timeout, tls=tls, method=method, max_redirects=max_redirects)
    except (ValidationError, ValueError, TypeError):
        return None


async def _invoke(operation: str, arguments: dict[str, Any], deadline: float, *, save_report=False) -> ToolResponse:
    global _active
    async with _active_lock:
        if _active >= MAX_CONCURRENT:
            return failure("busy", "Too many diagnostic operations are already running; retry later.")
        _active += 1
    process = None
    collector = None
    handed_off = False

    async def collect():
        output = await process.stdout.read()
        await process.wait()
        return output

    async def release_after_cleanup(task):
        global _active
        try:
            await task
        except BaseException:
            pass
        finally:
            async with _active_lock:
                _active -= 1

    def defer_cleanup():
        nonlocal collector, handed_off
        if process is None or handed_off:
            return
        if process.stdin is not None:
            process.stdin.close()  # EOF tells the worker not to start further checks.
        if collector is None:
            collector = asyncio.create_task(collect())
        task = asyncio.create_task(release_after_cleanup(collector))
        _cleanup_tasks.add(task)
        task.add_done_callback(_cleanup_tasks.discard)
        handed_off = True

    try:
        encoded = json.dumps({"operation": operation, "arguments": arguments}, ensure_ascii=True, allow_nan=False).encode("utf-8")
        try:
            async with asyncio.timeout(deadline):
                process = await asyncio.create_subprocess_exec(sys.executable, "-m", "pathdoctor._mcp_worker", stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
                process.stdin.write(encoded + b"\n")
                await process.stdin.drain()
                collector = asyncio.create_task(collect())
                stdout = await asyncio.shield(collector)
        except TimeoutError:
            defer_cleanup()
            return failure("timeout", "The operation exceeded its execution deadline.")
        if process.returncode != 0 or len(stdout) > MAX_JSON_BYTES:
            return failure("worker_error", "The diagnostic worker could not complete safely.")
        result = json.loads(stdout)
        if not isinstance(result, dict) or not isinstance(result.get("ok"), bool):
            return failure("worker_error", "The diagnostic worker returned an invalid response.")
        if not result["ok"]:
            code = result.get("error_code")
            allowed = {"missing_docker_sdk", "docker_unavailable", "container_not_found", "container_not_running", "permission_denied", "docker_api_error", "timeout", "output_limit", "worker_error", "unsupported_operation"}
            return failure(code if code in allowed else "worker_error", "The requested diagnostic could not be completed. Check the relevant dependency, permissions, target and timeout.")
        data = result.get("data")
        if not isinstance(data, dict):
            return failure("worker_error", "The diagnostic worker returned an invalid response.")
        if save_report:
            _save_report(data)
        return ToolResponse(ok=True, data=data, limitations=["Observations reflect the probe's execution environment and do not prove an application root cause."])
    except asyncio.CancelledError:
        defer_cleanup()
        raise
    except Exception:
        defer_cleanup()
        return failure("worker_error", "The diagnostic worker could not complete.")
    finally:
        if not handed_off:
            if process is not None and process.stdin is not None:
                process.stdin.close()
            async with _active_lock:
                _active -= 1


def _deadline(timeout: float, checks: int) -> float:
    return min(120.0, timeout * checks + 3.0)


@server.tool(annotations=PROBE_ANNOTATIONS)
async def diagnose_connection(target: TargetArg, port: PortArg | None = None, timeout: TimeoutArg = 5, tls: bool = False, method: Literal["HEAD", "GET"] = "HEAD", max_redirects: RedirectArg = 3) -> ReportResponse:
    """Diagnose one host/port or HTTP(S) URL locally. Network requests may have side effects."""
    request = _make_request(target, port, timeout, tls=tls, method=method, max_redirects=max_redirects)
    if request is None:
        return _typed(ReportResponse, failure("invalid_input", "Provide a valid hostname and port or HTTP(S) URL and valid bounded settings."))
    return _typed(ReportResponse, await _invoke("diagnose_connection", {"request": request.model_dump()}, _deadline(request.timeout, 4), save_report=True))


@server.tool(annotations=PROBE_ANNOTATIONS)
async def check_dns(host: HostArg, timeout: TimeoutArg = 5) -> CheckResponse:
    """Check local system resolution and direct DNS observations for a host."""
    request = _make_request(host, 53, timeout)
    if request is None or "://" in request.target:
        return _typed(CheckResponse, failure("invalid_input", "Provide a valid hostname or IP and timeout."))
    return _typed(CheckResponse, await _invoke("check_dns", {"request": request.model_dump()}, _deadline(request.timeout, 1)))


@server.tool(annotations=PROBE_ANNOTATIONS)
async def check_tcp(host: HostArg, port: PortArg, timeout: TimeoutArg = 5) -> CheckResponse:
    """Attempt a bounded TCP connection from this machine."""
    request = _make_request(host, port, timeout)
    if request is None or "://" in request.target:
        return _typed(CheckResponse, failure("invalid_input", "Provide a valid hostname or IP, port and timeout."))
    return _typed(CheckResponse, await _invoke("check_tcp", {"request": request.model_dump()}, _deadline(request.timeout, 1)))


@server.tool(annotations=PROBE_ANNOTATIONS)
async def check_tls(host: HostArg, port: PortArg, timeout: TimeoutArg = 5) -> CheckResponse:
    """Attempt TLS with certificate and hostname validation enabled."""
    request = _make_request(host, port, timeout, tls=True)
    if request is None or "://" in request.target:
        return _typed(CheckResponse, failure("invalid_input", "Provide a valid hostname or IP, port and timeout."))
    return _typed(CheckResponse, await _invoke("check_tls", {"request": request.model_dump()}, _deadline(request.timeout, 1)))


@server.tool(annotations=PROBE_ANNOTATIONS)
async def check_http(url: TargetArg, timeout: TimeoutArg = 5, method: Literal["HEAD", "GET"] = "HEAD", max_redirects: RedirectArg = 3) -> CheckResponse:
    """Make a bounded direct HTTP(S) request; even HEAD or GET may have side effects."""
    request = _make_request(url, None, timeout, method=method, max_redirects=max_redirects)
    if request is None or not request.target.lower().startswith(("http://", "https://")):
        return _typed(CheckResponse, failure("invalid_input", "Provide a valid HTTP(S) URL and bounded settings."))
    return _typed(CheckResponse, await _invoke("check_http", {"request": request.model_dump()}, _deadline(request.timeout, 1)))


@server.tool(annotations=PROBE_ANNOTATIONS)
async def inspect_local_environment(local_network: bool = False) -> LocalEnvironmentResponse:
    """Inspect prerequisites; opt in to local interfaces, routes and proxy presence."""
    return _typed(LocalEnvironmentResponse, await _invoke("inspect_local_environment", {"local_network": local_network}, 30 if local_network else 10))


@server.tool(annotations=PROBE_ANNOTATIONS)
async def inspect_docker(container: ContainerArg, timeout: TimeoutArg = 5) -> DockerInspectionResponse:
    """Inspect selected Docker container networking; requires access to a trusted Docker daemon."""
    try:
        validate_container(container)
        valid_timeout = Request(target="127.0.0.1", port=1, timeout=timeout).timeout
    except (ValidationError, ValueError, TypeError):
        return _typed(DockerInspectionResponse, failure("invalid_input", "Provide a valid container name and timeout."))
    return _typed(DockerInspectionResponse, await _invoke("inspect_docker", {"container": container, "timeout": valid_timeout}, _deadline(valid_timeout, 1)))


@server.tool(annotations=PROBE_ANNOTATIONS)
async def diagnose_docker_connection(container: ContainerArg, host: HostArg, port: PortArg, timeout: TimeoutArg = 5, compare: bool = True) -> ReportResponse:
    """Run DNS/TCP inside a running container using its existing Python; optionally compare with the host."""
    try:
        validate_container(container)
    except (ValueError, TypeError):
        return _typed(ReportResponse, failure("invalid_input", "Provide a valid container name."))
    request = _make_request(host, port, timeout)
    if request is None or "://" in request.target:
        return _typed(ReportResponse, failure("invalid_input", "Provide a valid hostname or IP, port and timeout."))
    return _typed(ReportResponse, await _invoke("diagnose_docker_connection", {"container": container, "request": request.model_dump(), "compare": compare}, _deadline(request.timeout, 3 if compare else 1), save_report=True))


@server.tool(annotations=PROBE_ANNOTATIONS)
async def diagnose_docker_web(container: ContainerArg, url: TargetArg, timeout: TimeoutArg = 5, method: Literal["HEAD", "GET"] = "HEAD", max_redirects: RedirectArg = 3, compare: bool = False) -> ReportResponse:
    """Run URL-based TLS/HTTP in a container; URL arguments may be visible to Docker/container observers."""
    try:
        validate_container(container)
    except (ValueError, TypeError):
        return _typed(ReportResponse, failure("invalid_input", "Provide a valid container name."))
    request = _make_request(url, None, timeout, method=method, max_redirects=max_redirects)
    if request is None or not request.target.lower().startswith(("http://", "https://")):
        return _typed(ReportResponse, failure("invalid_input", "Provide a valid HTTP(S) URL and bounded settings."))
    return _typed(ReportResponse, await _invoke("diagnose_docker_web", {"container": container, "request": request.model_dump(), "compare": compare}, _deadline(request.timeout, 3 if compare else 1), save_report=True))


def _aws_request(operation, region, instance, db, timeout, probe):
    try:
        return AWSRequest(operation=operation, region=region, instance_id=instance, db_identifier=db, timeout=timeout, probe_from_current_host=probe)
    except (ValidationError, ValueError, TypeError):
        return None


async def _aws_invoke(operation, request):
    deadline = min(120.0, request.timeout + (2 * min(request.timeout, 10) if request.probe_from_current_host else 0) + 3.0)
    return _typed(ReportResponse, await _invoke(operation, {"request": request.model_dump()}, deadline, save_report=True))


@server.tool(annotations=PROBE_ANNOTATIONS)
async def inspect_aws_identity(region: RegionArg | None = None, timeout: TimeoutArg = 30) -> ReportResponse:
    """Discover AWS credential provider, region and caller identity; uses the standard credential chain."""
    request = _aws_request("inspect", region, None, None, timeout, False)
    if request is None:
        return _typed(ReportResponse, failure("invalid_input", "Provide a valid AWS region and timeout."))
    return await _aws_invoke("inspect_aws_identity", request)


@server.tool(annotations=PROBE_ANNOTATIONS)
async def inspect_aws_network(instance_id: InstanceArg, db_identifier: DatabaseArg, region: RegionArg | None = None, timeout: TimeoutArg = 30) -> ReportResponse:
    """Inspect read-only EC2-to-RDS configuration; does not prove connectivity."""
    request = _aws_request("diagnose_rds", region, instance_id, db_identifier, timeout, False)
    if request is None:
        return _typed(ReportResponse, failure("invalid_input", "Provide a valid EC2 instance ID, RDS DB identifier, region and timeout."))
    return await _aws_invoke("inspect_aws_network", request)


@server.tool(annotations=PROBE_ANNOTATIONS)
async def diagnose_ec2_rds(instance_id: InstanceArg, db_identifier: DatabaseArg, region: RegionArg | None = None, timeout: TimeoutArg = 30, probe_from_current_host: bool = False) -> ReportResponse:
    """Inspect EC2-to-RDS configuration; an optional probe runs from the current host, not a verified EC2 source."""
    request = _aws_request("diagnose_rds", region, instance_id, db_identifier, timeout, probe_from_current_host)
    if request is None:
        return _typed(ReportResponse, failure("invalid_input", "Provide a valid EC2 instance ID, RDS DB identifier, region and timeout."))
    return await _aws_invoke("diagnose_ec2_rds", request)


@server.tool(annotations=READ_ANNOTATIONS)
async def get_diagnostic_report(report_id: Annotated[str, Field(min_length=1, max_length=64)]) -> ReportResponse:
    """Retrieve a recent report from this server process's temporary memory."""
    try:
        report_id = str(uuid.UUID(report_id))
    except (ValueError, TypeError, AttributeError):
        return _typed(ReportResponse, failure("invalid_input", "Provide a valid report ID."))
    _prune_reports()
    stored = _reports.get(report_id)
    if stored is None:
        return _typed(ReportResponse, failure("report_not_found", "Report was not found or has expired in this server process."))
    return ReportResponse(ok=True, data=Report.model_validate(stored[1]), limitations=["Reports are held only in server memory, expire after 15 minutes and may be evicted after 20 reports."])


def run():
    server.run(transport="stdio")
