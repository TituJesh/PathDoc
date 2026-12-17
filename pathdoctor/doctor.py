"""Local capability inspection with opt-in, bounded external checks."""

import importlib.util
import os
import platform
import shutil
import subprocess
import sys

from . import __version__
from .models import Request


def available(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError, ModuleNotFoundError):
        return False


def bounded_command(args: list[str], *, env=None, timeout=5):
    try:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=timeout, check=False, env=env)
        return result.returncode, result.stdout.strip()[:128]
    except (OSError, subprocess.TimeoutExpired):
        return None, ""


def item(status: str, detail: str):
    return {"status": status, "detail": detail}


def inspect_environment(*, docker=False, aws_credentials=False, network: Request | None = None, local_network=False):
    dependencies = {name: item("available" if available(module) else "unavailable", "Installed" if available(module) else "Install the project's required dependencies.") for name, module in (("pydantic", "pydantic"), ("dnspython", "dns"), ("rich", "rich"), ("typer", "typer"))}
    compatible = sys.version_info >= (3, 11)
    code, _ = bounded_command([sys.executable, "-c", "import socket; socket.getaddrinfo('localhost', None, type=socket.SOCK_STREAM)"])
    checks = {
        "python": item("available" if compatible else "unavailable", platform.python_version()),
        "pathdoctor": item("available", __version__),
        "os": item("available", f"{platform.system()} {platform.release()}"),
        "system_resolver": item("available" if code == 0 else "unknown", "System resolution of localhost succeeded; this does not verify external DNS." if code == 0 else "Resolution of localhost did not complete successfully; external DNS was not tested."),
        "network": item("not_checked", "Pass --network HOST:PORT to run DNS and TCP probes from this machine."),
        "docker_cli": item("available" if shutil.which("docker") else "unavailable", "Docker CLI found." if shutil.which("docker") else "Docker CLI not found; Docker SDK commands may still work if configured separately."),
        "docker_daemon": item("not_checked", "Pass --docker to check the daemon selected by the Docker CLI; SDK configuration may differ."),
        "docker_sdk": item("available" if available("docker") else "unavailable", "Optional Docker SDK module present." if available("docker") else "Optional Docker SDK module not installed."),
        "aws_sdk": item("available" if available("boto3") else "unavailable", "Optional Boto3 module present." if available("boto3") else "Optional Boto3 module not installed."),
        "aws_credentials": item("not_checked", "Pass --aws-credentials to inspect the credential chain; this may run configured credential processes. Metadata service is excluded."),
        "mcp_sdk": item("available" if available("mcp") else "unavailable", "Optional MCP SDK module present." if available("mcp") else "Optional MCP SDK module not installed; install the MCP extra."),
    }
    if docker:
        binary = shutil.which("docker")
        if binary is None:
            checks["docker_daemon"] = item("unavailable", "Docker CLI is not installed or not on PATH.")
        else:
            code, output = bounded_command([binary, "version", "--format", "{{.Server.Version}}"])
            responded = code == 0 and bool(output)
            checks["docker_daemon"] = item("available" if responded else "unknown", "Docker daemon responded." if responded else "Docker daemon did not respond successfully; inspect Docker configuration and permissions.")
    if aws_credentials:
        if not available("boto3"):
            checks["aws_credentials"] = item("unavailable", "Boto3 is not installed; credential discovery was not run.")
        else:
            env = os.environ.copy()
            env["AWS_EC2_METADATA_DISABLED"] = "true"
            code, output = bounded_command([sys.executable, "-c", "import boto3; print('available' if boto3.Session().get_credentials() is not None else 'not_found')"], env=env)
            if code == 0 and output == "available":
                checks["aws_credentials"] = item("available", "A credential provider returned credentials; validity and permissions were not verified. EC2 metadata was excluded.")
            elif code == 0 and output == "not_found":
                checks["aws_credentials"] = item("unavailable", "No credentials found in the tested chain. EC2 metadata was excluded.")
            else:
                checks["aws_credentials"] = item("unknown", "Credential discovery failed or timed out; EC2 metadata was excluded.")
    if network is not None:
        if not available("dns"):
            checks["network"] = item("unavailable", "The required dnspython module is missing; network checks were not run.")
        else:
            try:
                from .engine import run_check
            except ImportError:
                checks["network"] = item("unavailable", "A required diagnostic dependency could not be imported.")
            else:
                dns, tcp = run_check("dns", network), run_check("tcp", network)
                checks["network"] = {"status": "available" if tcp.status.value == "PASS" else "unknown", "detail": "Results apply only to this target; no general network availability is implied.", "dns": dns.model_dump(mode="json"), "tcp": tcp.model_dump(mode="json")}
    result = {"schema_version": "1.0", "required_dependencies": dependencies, "checks": checks}
    if local_network:
        from .local_network import inspect_local_network
        result["local_network"] = inspect_local_network()
    return result
