import json
import socket
import subprocess
import sys
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

import docker
import pytest
from typer.testing import CliRunner

from pathdoctor import _docker_worker, docker_provider
from pathdoctor.cli import app
from pathdoctor.models import CheckResult, Confidence, Request, Status
from pathdoctor.reporting import json_report, markdown_report, terminal_report


class FakeContainer:
    id = "a" * 64
    attrs = {
        "Id": "a" * 64, "Name": "/app", "State": {"Status": "running", "Running": True},
        "Config": {"Env": ["PASSWORD=topsecret"], "Labels": {"token": "topsecret"}, "Cmd": ["topsecret"]},
        "HostConfig": {"NetworkMode": "bridge", "Dns": ["8.8.8.8"], "Binds": ["topsecret"]},
        "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.18.0.2", "Gateway": "172.18.0.1", "GlobalIPv6Address": "", "IPv6Gateway": ""}}, "Ports": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}]}},
    }


def test_inspection_collects_only_network_fields_and_redacts():
    info = _docker_worker.inspect_container(FakeContainer())
    assert info["name"] == "app"
    assert info["networks"][0]["ipv4"] == "172.18.0.2"
    assert info["dns_servers_configured"] == ["8.8.8.8"]
    assert info["port_mappings"][0]["bindings"][0]["host_port"] == 8080
    assert "topsecret" not in json.dumps(info)


def fake_sdk(container=None, get_error=None, from_error=None, exec_error=None):
    class Containers:
        def get(self, name):
            if get_error:
                raise get_error
            return container or FakeContainer()
        def list(self, **kwargs):
            return [container or FakeContainer()]
    class Api:
        def exec_create(self, *args, **kwargs):
            if exec_error:
                raise exec_error
            return {"Id": "exec1"}
        def exec_start(self, *args, **kwargs):
            return iter([b'{"error":"probe_failed"}'])
        def exec_inspect(self, *args):
            return {"Running": False, "ExitCode": 0}
    class Client:
        containers = Containers()
        api = Api()
        def close(self):
            pass
    def from_env(**kwargs):
        if from_error:
            raise from_error
        return Client()
    return SimpleNamespace(from_env=from_env, errors=docker.errors)


def payload(action="probe"):
    return {"action": action, "container": "app", "host": "db", "port": 5432, "timeout": 5}


def test_docker_unavailable_and_missing_container_are_structured():
    unavailable = _docker_worker.perform(payload(), fake_sdk(from_error=RuntimeError("password=topsecret")))
    assert unavailable["error_category"] == "docker_unavailable"
    missing = _docker_worker.perform(payload(), fake_sdk(get_error=docker.errors.NotFound("topsecret")))
    assert missing["error_category"] == "container_not_found"
    assert "topsecret" not in json.dumps([unavailable, missing])


def test_docker_permission_error_does_not_echo_raw_details():
    response = SimpleNamespace(status_code=403, reason="denied")
    error = docker.errors.APIError("topsecret", response=response)
    result = _docker_worker.perform(payload(), fake_sdk(exec_error=error))
    assert result["error_category"] == "permission_denied"
    assert "topsecret" not in json.dumps(result)


def test_exec_failure_does_not_fall_back_to_host_or_echo_details():
    response = SimpleNamespace(status_code=500, reason="server error")
    error = docker.errors.APIError("python3 missing; topsecret", response=response)
    result = _docker_worker.perform(payload(), fake_sdk(exec_error=error))
    assert result["status"] == "error"
    assert result["error_category"] == "docker_api_error"
    assert "Python 3" in result["message"]
    assert "topsecret" not in json.dumps(result)


def test_stopped_container_is_not_executed():
    stopped = FakeContainer()
    stopped.attrs = {**FakeContainer.attrs, "State": {"Status": "exited", "Running": False}}
    result = _docker_worker.perform(payload(), fake_sdk(container=stopped))
    assert result["error_category"] == "container_not_running"


def test_docker_exec_argument_vector_and_local_probe_fixture():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    class Api:
        command = None
        def exec_create(self, container_id, cmd, **kwargs):
            self.command = cmd
            assert container_id == FakeContainer.id
            assert kwargs == {"stdout": True, "stderr": False, "stdin": False, "tty": False, "privileged": False}
            return {"Id": "x"}
        def exec_start(self, *args, **kwargs):
            # Run the same fixed scripts locally to exercise their actual protocol;
            # this is not a Docker integration test.
            result = subprocess.run([sys.executable] + self.command[1:], capture_output=True, timeout=5, check=True)
            return iter([result.stdout])
        def exec_inspect(self, *args):
            return {"Running": False, "ExitCode": 0}
    api = Api()
    try:
        result = _docker_worker.execute(SimpleNamespace(api=api), FakeContainer(), "127.0.0.1", listener.getsockname()[1], 5)
    finally:
        listener.close()
    assert api.command[:4] == ["python3", "-I", "-S", "-B"]
    probe = docker_provider.ContainerProbe.model_validate(result)
    assert probe.dns.status == "PASS"
    assert probe.tcp.status == "PASS"
    assert probe.tcp.attempts[0].address == "127.0.0.1"


def test_in_container_watchdog_times_out_inner_process():
    from pathdoctor._container_probe import RUNNER
    result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", RUNNER, "import time; time.sleep(10)", "example.test", "80", "0.3"], capture_output=True, text=True, timeout=3, check=True)
    assert json.loads(result.stdout) == {"error": "timeout"}


def test_container_exec_output_is_bounded():
    class Api:
        def exec_create(self, *args, **kwargs):
            return {"Id": "x"}
        def exec_start(self, *args, **kwargs):
            return iter([b"x" * 16385])
    result = _docker_worker.execute(SimpleNamespace(api=Api()), FakeContainer(), "db", 80, 5)
    assert result == {"error": "output_limit"}


def test_bounded_worker_timeout_and_no_raw_error(monkeypatch):
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("secret", 1)
    monkeypatch.setattr(docker_provider.subprocess, "run", timeout)
    result = docker_provider.docker_operation("inspect", container="app", timeout=1)
    assert result["error_category"] == "timeout"
    assert "secret" not in json.dumps(result)


def test_missing_sdk_is_explained(monkeypatch):
    class Result:
        returncode = 0
        stdout = json.dumps({"status": "error", "error_category": "missing_docker_sdk", "message": "Install the Docker extra to use Docker commands."})
    monkeypatch.setattr(docker_provider.subprocess, "run", lambda *a, **k: Result())
    result = CliRunner().invoke(app, ["docker", "list", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["error_category"] == "missing_docker_sdk"


def test_unavailable_probe_does_not_claim_success(monkeypatch):
    monkeypatch.setattr(docker_provider, "docker_operation", lambda *a, **k: {"status": "error", "error_category": "docker_unavailable", "message": "Docker is unavailable."})
    report = docker_provider.diagnose_container("app", Request(target="127.0.0.1", port=80))
    assert report.overall_status == Status.WARNING
    assert [c.status for c in report.checks] == [Status.UNKNOWN, Status.SKIPPED, Status.SKIPPED]
    assert report.findings[0].classification == Confidence.UNKNOWN


def test_invalid_probe_output_cannot_fabricate_success(monkeypatch):
    fake = {"status": "ok", "container": _docker_worker.inspect_container(FakeContainer()), "probe": {"dns": {"status": "PASS", "addresses": ["secret"], "duration_ms": 0, "error": None}, "tcp": {"status": "PASS", "attempts": [], "duration_ms": 0, "error": None}}}
    monkeypatch.setattr(docker_provider, "docker_operation", lambda *a, **k: fake)
    report = docker_provider.diagnose_container("app", Request(target="127.0.0.1", port=80))
    assert report.checks[-1].status == Status.UNKNOWN
    assert "secret" not in json_report(report)


def test_probe_rejects_tcp_address_not_returned_by_dns():
    value = {"dns": {"status": "PASS", "addresses": ["192.0.2.1"], "duration_ms": 1, "error": None}, "tcp": {"status": "PASS", "attempts": [{"address": "192.0.2.2", "family": "IPv4", "result": "connected", "duration_ms": 1}], "duration_ms": 1, "error": None}}
    with pytest.raises(ValueError):
        docker_provider.ContainerProbe.model_validate(value)


def test_probe_dns_failure_requires_tcp_not_to_run():
    value = {"dns": {"status": "FAIL", "addresses": [], "duration_ms": 1, "error": "resolution_error"}, "tcp": {"status": "PASS", "attempts": [{"address": "192.0.2.2", "family": "IPv4", "result": "connected", "duration_ms": 1}], "duration_ms": 1, "error": None}}
    with pytest.raises(ValueError):
        docker_provider.ContainerProbe.model_validate(value)


def test_compare_finds_observed_differences_without_attributing_root_cause(monkeypatch):
    time = datetime.now(timezone.utc)
    def host(category, request):
        return CheckResult(check_id=category, category=category, target="db:5432", started_at=time, completed_at=time, duration_ms=0, status="PASS", observed={"system_addresses": ["192.0.2.1"]} if category == "dns" else {"attempts": []})
    fake_probe = {"dns": {"status": "PASS", "addresses": ["192.0.2.2"], "duration_ms": 1, "error": None}, "tcp": {"status": "FAIL", "attempts": [{"address": "192.0.2.2", "family": "IPv4", "result": "connection_refused", "duration_ms": 1}], "duration_ms": 1, "error": "connection_refused"}}
    monkeypatch.setattr(docker_provider, "run_check", host)
    monkeypatch.setattr(docker_provider, "docker_operation", lambda *a, **k: {"status": "ok", "container": _docker_worker.inspect_container(FakeContainer()), "probe": fake_probe})
    report = docker_provider.diagnose_container("app", Request(target="db", port=5432), compare=True)
    assert report.overall_status == Status.FAIL
    assert all(f.classification == Confidence.CONFIRMED for f in report.findings)
    assert {tuple(f.evidence_check_ids) for f in report.findings} == {("host.dns", "container.dns"), ("host.tcp", "container.tcp")}
    assert "loopback" in report.findings[1].reasoning
    assert "host.dns" in terminal_report(report) and "container.dns" in markdown_report(report)
    assert "topsecret" not in json_report(report)


@pytest.mark.parametrize("name", ["--privileged", "../etc", "app;echo", "", "x" * 129])
def test_container_name_validation(name):
    with pytest.raises(ValueError):
        docker_provider.validate_container(name)


def test_docker_cli_accepts_url_and_rejects_invalid_container(monkeypatch):
    runner = CliRunner()
    assert runner.invoke(app, ["docker", "inspect", "../etc"]).exit_code == 2
    monkeypatch.setattr(docker_provider, "docker_operation", lambda *a, **k: {"status": "error", "error_category": "docker_unavailable", "message": "Docker unavailable."})
    result = runner.invoke(app, ["docker", "check", "app", "https://example.com", "--json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["checks"][-1]["status"] == "SKIPPED"
