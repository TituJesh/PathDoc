"""PathDoc command line interface."""

import json
import sys
from enum import Enum
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import settings
from .doctor import inspect_environment
from .models import Request, Status
from .reporting import json_report, markdown_report, terminal_report

app = typer.Typer(no_args_is_help=True, invoke_without_command=True, add_completion=False, help="Local connectivity diagnostics backed by observable evidence.")
docker_app = typer.Typer(no_args_is_help=True, help="Inspect Docker and run network probes inside a running container.")
app.add_typer(docker_app, name="docker")
aws_app = typer.Typer(no_args_is_help=True, help="Read-only AWS identity and EC2-to-RDS configuration investigation.")
app.add_typer(aws_app, name="aws")


def emit_report(output: str):
    """Write safely even when redirected stdout cannot encode Unicode."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    safe_output = output.encode(encoding, errors="backslashreplace").decode(encoding)
    typer.echo(safe_output, nl=not safe_output.endswith("\n"))


class OutputFormat(str, Enum):
    terminal = "terminal"
    json = "json"
    markdown = "markdown"


def parse_target(value: str, port: int | None):
    if "://" in value:
        return value, port
    if value.startswith("["):
        close = value.find("]")
        if close < 0:
            raise ValueError("invalid target")
        host, remainder = value[1:close], value[close + 1:]
        if remainder:
            if port is not None or not remainder.startswith(":") or not remainder[1:].isdigit():
                raise ValueError("invalid port")
            port = int(remainder[1:])
        return host, port
    if value.count(":") == 1:
        host, suffix = value.rsplit(":", 1)
        if port is not None or not suffix.isdigit():
            raise ValueError("invalid port")
        return host, int(suffix)
    return value, port


def make_request(target, port, timeout, tls, method, max_redirects):
    try:
        host, parsed_port = parse_target(target, port)
        config = settings(timeout, max_redirects)
        return Request(target=host, port=parsed_port, timeout=config.timeout, tls=tls, method=method.upper(), max_redirects=config.max_redirects)
    except (ValueError, ValidationError):
        # Validation errors may contain the original URL and secrets. Do not print them.
        raise typer.BadParameter("Invalid target or settings. Use HOST:PORT, [IPv6]:PORT, or an HTTP(S) URL; check timeout, method and redirect limit.", param_hint="TARGET") from None


@app.callback()
def main(version: Annotated[bool, typer.Option("--version", is_eager=True, help="Show the PathDoc version.")] = False):
    if version:
        typer.echo(__version__)
        raise typer.Exit()


@app.command()
def check(
    target: Annotated[str, typer.Argument(help="HOST:PORT, [IPv6]:PORT, or an HTTP(S) URL.")],
    port: Annotated[int | None, typer.Option("--port", help="Port for a hostname or IP passed without :PORT.")] = None,
    timeout: Annotated[float | None, typer.Option("--timeout", help="Per-check timeout in seconds (0 < value <= 30).")]=None,
    tls: Annotated[bool, typer.Option("--tls", help="Also test TLS for a raw host and port.")]=False,
    method: Annotated[str, typer.Option("--method", help="HTTP method: HEAD or GET.")]= "HEAD",
    max_redirects: Annotated[int | None, typer.Option("--max-redirects", help="Maximum HTTP redirects (0–5).")]=None,
    output_format: Annotated[OutputFormat, typer.Option("--format", help="Output format.")]=OutputFormat.terminal,
    json_output: Annotated[bool, typer.Option("--json", help="Shortcut for --format json.")]=False,
):
    """Diagnose a single local-to-target connection."""
    if json_output and output_format != OutputFormat.terminal:
        raise typer.BadParameter("Use either --json or --format, not both.")
    request = make_request(target, port, timeout, tls, method, max_redirects)
    try:
        from .engine import diagnose
    except ImportError:
        typer.echo("Required diagnostic dependencies are unavailable. Check the installation and run pathdoc doctor.", err=True)
        raise typer.Exit(code=1) from None
    report = diagnose(request)
    chosen = OutputFormat.json if json_output else output_format
    output = {OutputFormat.terminal: terminal_report, OutputFormat.json: json_report, OutputFormat.markdown: markdown_report}[chosen](report)
    emit_report(output)
    if report.overall_status != Status.PASS:
        raise typer.Exit(code=1)


def _system_probe(kind, target, timeout, max_hops, output_format, json_output):
    from .system_network import system_probe
    if json_output and output_format != OutputFormat.terminal:
        raise typer.BadParameter("Use either --json or --format, not both.")
    try:
        report = system_probe(kind, target, timeout, max_hops)
    except (ValidationError, ValueError, TypeError):
        raise typer.BadParameter("Provide a valid hostname or IP address and bounded timeout/hop count.") from None
    chosen = OutputFormat.json if json_output else output_format
    emit_report({OutputFormat.terminal: terminal_report, OutputFormat.json: json_report, OutputFormat.markdown: markdown_report}[chosen](report))
    if report.overall_status != Status.PASS:
        raise typer.Exit(code=1)


@app.command("ping")
def ping(target: Annotated[str, typer.Argument(help="Authorized hostname or IP address.")], timeout: Annotated[float, typer.Option("--timeout", help="Overall time limit in seconds (0–30).")] = 5, output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.terminal, json_output: Annotated[bool, typer.Option("--json")] = False):
    """Send one opt-in ICMP echo using the system ping utility."""
    _system_probe("ping", target, timeout, 20, output_format, json_output)


@app.command("trace")
def trace(target: Annotated[str, typer.Argument(help="Authorized hostname or IP address.")], timeout: Annotated[float, typer.Option("--timeout", help="Overall time limit in seconds (0–30).")] = 10, max_hops: Annotated[int, typer.Option("--max-hops", help="Maximum hops (1–20).")] = 20, output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.terminal, json_output: Annotated[bool, typer.Option("--json")] = False):
    """Run an opt-in bounded system traceroute; hops are incomplete evidence."""
    _system_probe("trace", target, timeout, max_hops, output_format, json_output)


@app.command()
def doctor(
    docker: Annotated[bool, typer.Option("--docker", help="Contact the configured Docker daemon (may be remote).")]=False,
    aws_credentials: Annotated[bool, typer.Option("--aws-credentials", help="Run the AWS credential chain (may run configured credential processes; EC2 metadata excluded).")]=False,
    network: Annotated[str | None, typer.Option("--network", help="Explicit target HOST:PORT for DNS and TCP probes.")]=None,
    local_network: Annotated[bool, typer.Option("--local-network", help="Inspect local interfaces, routes and proxy presence; results may contain network identifiers.")]=False,
    timeout: Annotated[float | None, typer.Option("--timeout", help="Per-network-check timeout in seconds.")]=None,
    json_output: Annotated[bool, typer.Option("--json", help="Output structured JSON.")]=False,
):
    """Inspect local prerequisites; external checks require explicit options."""
    request = make_request(network, None, timeout, False, "HEAD", None) if network else None
    if request and "://" in request.target:
        raise typer.BadParameter("Use HOST:PORT for --network.")
    result = inspect_environment(docker=docker, aws_credentials=aws_credentials, network=request, local_network=local_network)
    if json_output:
        typer.echo(json.dumps(result, indent=2))
    else:
        console = Console()
        table = Table("Capability", "Status", "Details")
        for name, value in result["required_dependencies"].items():
            table.add_row(name, value["status"], value["detail"])
        for name, value in result["checks"].items():
            table.add_row(name, value["status"], value["detail"])
        console.print(table)
        if local_network:
            typer.echo(json.dumps(result["local_network"], indent=2, ensure_ascii=True))
    if any(value["status"] == "unavailable" for value in result["required_dependencies"].values()) or result["checks"]["python"]["status"] == "unavailable":
        raise typer.Exit(code=1)


@app.command("mcp")
def mcp_command():
    """Run the local stdio MCP server (requires the optional MCP extra)."""
    try:
        from .mcp_server import run
    except ImportError:
        typer.echo('MCP support is unavailable. Install the optional extra with pip install ".[mcp]".', err=True)
        raise typer.Exit(code=1) from None
    run()


def _docker_timeout(timeout):
    try:
        return settings(timeout, None).timeout
    except ValidationError:
        raise typer.BadParameter("Invalid timeout or configuration.") from None


def _docker_inspection(action, container, timeout, json_output):
    from .docker_provider import docker_operation
    try:
        result = docker_operation(action, timeout=_docker_timeout(timeout), container=container)
    except ValueError:
        raise typer.BadParameter("Invalid container name or timeout.") from None
    if json_output:
        typer.echo(json.dumps(result, indent=2))
    elif result["status"] == "error":
        typer.echo(f"Docker unavailable ({result.get('error_category', 'unknown')}): {result.get('message', '')}")
    elif action == "list":
        table = Table("Name", "ID", "State", "Network mode")
        for container_info in result["containers"]:
            table.add_row(container_info["name"], container_info["id"][:12], container_info["state"], container_info["network_mode"])
        Console().print(table)
        typer.echo("At most 100 running containers are shown.")
    else:
        typer.echo(json.dumps(result["container"], indent=2))
    if result["status"] != "ok":
        raise typer.Exit(code=1)


@docker_app.command("list")
def docker_list(timeout: Annotated[float | None, typer.Option("--timeout", help="Docker API deadline in seconds.")] = None, json_output: Annotated[bool, typer.Option("--json", help="Output JSON.")] = False):
    """List up to 100 running containers."""
    _docker_inspection("list", None, timeout, json_output)


@docker_app.command("inspect")
def docker_inspect(container: Annotated[str, typer.Argument(help="Container name or ID.")], timeout: Annotated[float | None, typer.Option("--timeout", help="Docker API deadline in seconds.")] = None, json_output: Annotated[bool, typer.Option("--json", help="Output JSON.")] = False):
    """Show selected container network settings without environment or labels."""
    _docker_inspection("inspect", container, timeout, json_output)


def _docker_diagnose(container, target, timeout, output_format, json_output, compare):
    from .docker_provider import diagnose_container
    if json_output and output_format != OutputFormat.terminal:
        raise typer.BadParameter("Use either --json or --format, not both.")
    request = make_request(target, None, timeout, False, "HEAD", None)
    try:
        report = diagnose_container(container, request, compare=compare)
    except ValueError:
        raise typer.BadParameter("Use a valid container name and HOST:PORT, [IPv6]:PORT, or HTTP(S) URL target.") from None
    chosen = OutputFormat.json if json_output else output_format
    output = {OutputFormat.terminal: terminal_report, OutputFormat.json: json_report, OutputFormat.markdown: markdown_report}[chosen](report)
    emit_report(output)
    if report.overall_status != Status.PASS:
        raise typer.Exit(code=1)


@docker_app.command("check")
def docker_check(container: str, target: str, timeout: Annotated[float | None, typer.Option("--timeout", help="Per-operation deadline in seconds.")] = None, output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.terminal, json_output: Annotated[bool, typer.Option("--json")] = False):
    """Run DNS/TCP or URL-based TLS/HTTP probes using Python 3 in the container."""
    _docker_diagnose(container, target, timeout, output_format, json_output, False)


@docker_app.command("compare")
def docker_compare(container: str, target: str, timeout: Annotated[float | None, typer.Option("--timeout", help="Per-operation deadline in seconds.")] = None, output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.terminal, json_output: Annotated[bool, typer.Option("--json")] = False):
    """Compare independent host and in-container observations."""
    _docker_diagnose(container, target, timeout, output_format, json_output, True)


def _aws_report(operation, region, instance, db, timeout, probe, output_format, json_output):
    from .aws_models import AWSRequest
    from .aws_provider import investigate_aws
    if json_output and output_format != OutputFormat.terminal:
        raise typer.BadParameter("Use either --json or --format, not both.")
    try:
        request = AWSRequest(operation=operation, region=region, instance_id=instance, db_identifier=db, timeout=timeout, probe_from_current_host=probe)
    except ValidationError:
        raise typer.BadParameter("Provide valid AWS region, EC2 instance ID, RDS DB identifier and timeout.") from None
    report = investigate_aws(request)
    chosen = OutputFormat.json if json_output else output_format
    output = {OutputFormat.terminal: terminal_report, OutputFormat.json: json_report, OutputFormat.markdown: markdown_report}[chosen](report)
    emit_report(output)
    if report.overall_status != Status.PASS:
        raise typer.Exit(code=1)


@aws_app.command("inspect")
def aws_inspect(region: Annotated[str | None, typer.Option("--region", help="AWS region; defaults to the SDK configuration.")] = None, timeout: Annotated[float, typer.Option("--timeout", help="Total AWS investigation budget, in seconds (max 30).")] = 30, output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.terminal, json_output: Annotated[bool, typer.Option("--json")] = False):
    """Discover the AWS credential provider, region and caller identity."""
    _aws_report("inspect", region, None, None, timeout, False, output_format, json_output)


@aws_app.command("diagnose-rds")
def aws_diagnose_rds(instance: Annotated[str, typer.Option("--instance", help="EC2 instance ID.")], db: Annotated[str, typer.Option("--db", help="RDS DB instance identifier.")], region: Annotated[str | None, typer.Option("--region", help="AWS region; defaults to the SDK configuration.")] = None, timeout: Annotated[float, typer.Option("--timeout", help="Total AWS configuration budget, in seconds (max 30).")] = 30, probe_from_current_host: Annotated[bool, typer.Option("--probe-from-current-host", help="Also probe the RDS endpoint from this machine; its identity as the EC2 instance is not verified.")] = False, output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.terminal, json_output: Annotated[bool, typer.Option("--json")] = False):
    """Inspect EC2-to-RDS configuration using read-only AWS APIs."""
    _aws_report("diagnose_rds", region, instance, db, timeout, probe_from_current_host, output_format, json_output)


if __name__ == "__main__":
    app()
