import json
import platform
import re
import subprocess

import pytest
from typer.testing import CliRunner

from pathdoctor import system_network
from pathdoctor.cli import app
from pathdoctor.models import Status


def test_ping_windows_requires_actual_echo(monkeypatch):
    monkeypatch.setattr(system_network.platform, "system", lambda: "Windows")
    monkeypatch.setattr(system_network.shutil, "which", lambda name: "ping.exe")
    monkeypatch.setattr(system_network, "_execute", lambda args, timeout: (0, False, b"Request timed out. fixture-secret"))
    report = system_network.system_probe("ping", "127.0.0.1", 5)
    assert report.overall_status == Status.WARNING
    assert "fixture-secret" not in report.model_dump_json()
    monkeypatch.setattr(system_network, "_execute", lambda args, timeout: (0, False, b"Reply from 127.0.0.1: bytes=32 time<1ms TTL=128"))
    assert system_network.system_probe("ping", "127.0.0.1", 5).overall_status == Status.PASS


def test_trace_returns_only_validated_hops_and_is_not_connectivity_proof(monkeypatch):
    monkeypatch.setattr(system_network.platform, "system", lambda: "Linux")
    monkeypatch.setattr(system_network.shutil, "which", lambda name: "/usr/bin/traceroute")
    monkeypatch.setattr(system_network, "_execute", lambda args, timeout: (0, False, b" 1 192.0.2.1 0.1 ms fixture-secret\n 2 * * *\n"))
    report = system_network.system_probe("trace", "example.test", 5, 2)
    assert report.overall_status == Status.WARNING
    assert report.checks[0].observed["hops"] == [{"hop": 1, "addresses": ["192.0.2.1"]}, {"hop": 2, "addresses": []}]
    assert "fixture-secret" not in report.model_dump_json()


def test_missing_utility_and_invalid_target_are_safe(monkeypatch):
    monkeypatch.setattr(system_network.shutil, "which", lambda name: None)
    assert system_network.system_probe("ping", "localhost", 5).overall_status == Status.SKIPPED
    with pytest.raises(ValueError):
        system_network.system_probe("ping", "host;echo-secret", 5)
    with pytest.raises(ValueError):
        system_network.system_probe("trace", "localhost", 5, 21)


def test_live_loopback_ping_cli():
    executable = system_network.shutil.which("ping")
    if not executable:
        pytest.skip("ping utility unavailable")
    windows = platform.system() == "Windows"
    command = [executable, "-n", "1", "-w", "1000", "127.0.0.1"] if windows else [executable, "-c", "1", "127.0.0.1"]
    reference = subprocess.run(command, capture_output=True, timeout=5, check=False)
    if reference.returncode or (windows and not re.search(rb"\bTTL\s*=\s*\d+", reference.stdout, re.IGNORECASE)):
        pytest.skip("The system utility could not confirm an ICMP loopback reply in this environment")
    result = CliRunner().invoke(app, ["ping", "127.0.0.1", "--timeout", "5", "--json"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["checks"][0]["observed"]["reply_observed"] is True
