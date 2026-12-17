"""Opt-in integration test against an existing, explicitly selected container.

No container or network is created, changed, or removed. The test starts the
documented Python probe inside the container and opens a TCP connection attempt
to its own loopback port 1. Set PATHDOCTOR_DOCKER_TEST_CONTAINER to opt in.
"""

import os

import pytest

from pathdoctor.docker_provider import diagnose_container, docker_operation
from pathdoctor.models import Request, Status


@pytest.mark.skipif(not os.environ.get("PATHDOCTOR_DOCKER_TEST_CONTAINER"), reason="No existing Docker test container was explicitly selected")
def test_existing_container_real_exec_and_comparison():
    name = os.environ["PATHDOCTOR_DOCKER_TEST_CONTAINER"]
    inspection = docker_operation("inspect", timeout=15, container=name)
    assert inspection["status"] == "ok", inspection.get("message")
    assert inspection["container"]["running"], "Selected container must be running"
    report = diagnose_container(name, Request(target="127.0.0.1", port=1, timeout=15), compare=True)
    checks = {c.check_id: c for c in report.checks}
    assert checks["container.info"].status == Status.PASS
    assert checks["container.dns"].status == Status.PASS
    assert checks["container.dns"].observed["system_addresses"] == ["127.0.0.1"]
    assert checks["container.tcp"].status in (Status.PASS, Status.FAIL)
    assert checks["host.dns"].status == Status.PASS


@pytest.mark.skipif(not os.environ.get("PATHDOCTOR_DOCKER_TEST_CONTAINER"), reason="No existing Docker test container was explicitly selected")
def test_existing_container_web_probe_executes_in_container():
    name = os.environ["PATHDOCTOR_DOCKER_TEST_CONTAINER"]
    report = diagnose_container(name, Request(target="http://127.0.0.1:1/", timeout=15))
    checks = {c.check_id: c for c in report.checks}
    assert checks["container.info"].status == Status.PASS
    assert checks["container.http"].status in (Status.PASS, Status.WARNING, Status.FAIL)
    assert checks["container.http"].error_category != "invalid_probe_output"
