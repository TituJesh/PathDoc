import json
import os
import socket
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
from typer.testing import CliRunner

from pathdoctor.cli import app, parse_target
from pathdoctor.config import settings
from pathdoctor import doctor

runner = CliRunner()


@pytest.fixture
def http_server():
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            self.end_headers()
        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join()


def test_cli_help_and_version():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "check" in result.output and "doctor" in result.output
    version = runner.invoke(app, ["--version"])
    assert version.exit_code == 0
    assert version.stdout.strip() == "0.1.0.dev0"


def test_cli_check_json_real_local_server(http_server):
    port = http_server.server_address[1]
    result = runner.invoke(app, ["check", f"http://127.0.0.1:{port}/private?token=secret", "--json"])
    assert result.exit_code == 0, result.output
    parsed = json.loads(result.stdout)
    assert parsed["overall_status"] == "PASS"
    assert [c["category"] for c in parsed["checks"]] == ["dns", "tcp", "http"]
    assert "secret" not in result.output and "/private" not in result.output


def test_cli_check_markdown_and_port_option(http_server):
    port = str(http_server.server_address[1])
    result = runner.invoke(app, ["check", "127.0.0.1", "--port", port, "--format", "markdown"])
    assert result.exit_code == 0, result.output
    assert "# PathDoc diagnostic report" in result.stdout
    assert "## Check evidence" in result.stdout


def test_terminal_report_with_ascii_redirect(http_server):
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "ascii:strict"
    result = subprocess.run(
        [sys.executable, "-m", "pathdoctor.cli", "check", f"http://127.0.0.1:{http_server.server_address[1]}/"],
        env=env, capture_output=True, text=True, encoding="ascii", timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "PathDoc:" in result.stdout and "PASS" in result.stdout


def test_cli_failure_returns_json_and_nonzero():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    try:
        port = listener.getsockname()[1]
        result = runner.invoke(app, ["check", f"127.0.0.1:{port}", "--json", "--timeout", "5"])
    finally:
        listener.close()
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    # An OS may refuse a connection or let this non-listening port time out.
    assert report["overall_status"] in ("FAIL", "WARNING")
    tcp = next(c for c in report["checks"] if c["category"] == "tcp")
    assert tcp["status"] in ("FAIL", "UNKNOWN")


@pytest.mark.parametrize("arguments", [
    ["check", "https://user:secret@example.com/?token=secret"],
    ["check", "127.0.0.1:0"],
    ["check", "127.0.0.1:80", "--timeout", "0"],
    ["check", "127.0.0.1:80", "--method", "POST"],
    ["check", "127.0.0.1:80", "--json", "--format", "markdown"],
])
def test_cli_invalid_input_is_usage_error_and_does_not_echo_secret(arguments):
    result = runner.invoke(app, arguments)
    assert result.exit_code == 2
    assert "secret" not in result.output


def test_target_parsing_ipv6_and_ambiguous_ports():
    assert parse_target("[::1]:443", None) == ("::1", 443)
    assert parse_target("::1", 443) == ("::1", 443)
    with pytest.raises(ValueError):
        parse_target("example.com:80", 443)


def test_environment_configuration_and_overrides(monkeypatch):
    monkeypatch.setenv("PATHDOCTOR_TIMEOUT", "7.5")
    monkeypatch.setenv("PATHDOCTOR_MAX_REDIRECTS", "2")
    assert settings(None, None).timeout == 7.5
    assert settings(None, None).max_redirects == 2
    assert settings(1, 0).timeout == 1
    assert settings(1, 0).max_redirects == 0
    monkeypatch.setenv("PATHDOCTOR_TIMEOUT", "secret")
    result = runner.invoke(app, ["check", "127.0.0.1:80"])
    assert result.exit_code == 2
    assert "secret" not in result.output


def test_doctor_defaults_never_run_external_checks(monkeypatch):
    calls = []
    monkeypatch.setattr(doctor, "bounded_command", lambda args, **kwargs: (calls.append(args) or (0, "")))
    result = doctor.inspect_environment()
    assert len(calls) == 1 and "localhost" in calls[0][-1]
    assert result["checks"]["network"]["status"] == "not_checked"
    assert result["checks"]["docker_daemon"]["status"] == "not_checked"
    assert result["checks"]["aws_credentials"]["status"] == "not_checked"


def test_doctor_optional_missing_and_failed_daemon_are_honest(monkeypatch):
    monkeypatch.setattr(doctor, "available", lambda module: module not in ("boto3", "docker", "mcp"))
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "docker")
    monkeypatch.setattr(doctor, "bounded_command", lambda args, **kwargs: (None, ""))
    result = doctor.inspect_environment(docker=True, aws_credentials=True)
    assert result["checks"]["docker_daemon"]["status"] == "unknown"
    assert result["checks"]["aws_credentials"]["status"] == "unavailable"
    assert result["checks"]["system_resolver"]["status"] == "unknown"


def test_doctor_does_not_claim_docker_available_from_empty_output(monkeypatch):
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "docker")
    monkeypatch.setattr(doctor, "bounded_command", lambda args, **kwargs: (0, ""))
    assert doctor.inspect_environment(docker=True)["checks"]["docker_daemon"]["status"] == "unknown"


def test_doctor_json_network_probe_on_local_server(http_server):
    port = http_server.server_address[1]
    result = runner.invoke(app, ["doctor", "--network", f"127.0.0.1:{port}", "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["checks"]["network"]["status"] == "available"
    assert data["checks"]["network"]["tcp"]["status"] == "PASS"


def test_doctor_required_dependency_missing_is_nonzero(monkeypatch):
    original = doctor.available
    monkeypatch.setattr(doctor, "available", lambda name: False if name == "dns" else original(name))
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["required_dependencies"]["dnspython"]["status"] == "unavailable"


@pytest.mark.parametrize("output,status", [("available", "available"), ("not_found", "unavailable"), ("unexpected", "unknown")])
def test_doctor_credential_discovery_excludes_metadata(monkeypatch, output, status):
    monkeypatch.setattr(doctor, "available", lambda module: True)
    calls = []
    def fake_command(args, **kwargs):
        calls.append((args, kwargs))
        return (0, output) if "import boto3" in args[-1] else (0, "")
    monkeypatch.setattr(doctor, "bounded_command", fake_command)
    result = doctor.inspect_environment(aws_credentials=True)
    assert result["checks"]["aws_credentials"]["status"] == status
    assert calls[-1][1]["env"]["AWS_EC2_METADATA_DISABLED"] == "true"
    assert "permissions" in result["checks"]["aws_credentials"]["detail"] if status == "available" else True
