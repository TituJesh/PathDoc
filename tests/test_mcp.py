import asyncio
import json
import sys
import tempfile
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from pathdoctor import __version__, mcp_server
from pathdoctor.models import Report, Status


@pytest.fixture
def http_server():
    class Handler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.send_response(200)
            self.send_header("Set-Cookie", "session=supersecret")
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


def server_params():
    return StdioServerParameters(command=sys.executable, args=["-m", "pathdoctor.cli", "mcp"])


def run(coro):
    return asyncio.run(coro)


def test_stdio_transport_tools_diagnostics_cache_and_redaction(http_server):
    async def exercise(errors):
        port = http_server.server_address[1]
        async with stdio_client(server_params(), errlog=errors) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=30) as session:
                initialization = await session.initialize()
                assert initialization.server_info.version == __version__
                listing = await session.list_tools()
                tools = {tool.name: tool for tool in listing.tools}
                assert set(tools) == {"diagnose_connection", "check_dns", "check_tcp", "check_tls", "check_http", "inspect_local_environment", "inspect_docker", "diagnose_docker_connection", "diagnose_docker_web", "inspect_aws_identity", "inspect_aws_network", "diagnose_ec2_rds", "get_diagnostic_report"}
                assert all(tool.output_schema for tool in tools.values())
                invalid_aws = await session.call_tool("inspect_aws_network", {"instance_id": "not-an-instance", "db_identifier": "testdb", "region": "us-east-1"})
                assert invalid_aws.structured_content["error"]["code"] == "invalid_input"
                assert tools["check_tcp"].input_schema["properties"]["port"]["maximum"] == 65535
                assert tools["check_tcp"].input_schema["properties"]["host"]["maxLength"] == 253
                assert tools["inspect_local_environment"].annotations.open_world_hint is True
                assert "probe_from_ec2" not in tools["diagnose_ec2_rds"].input_schema.get("properties", {})

                for tool, args in [("check_dns", {"host": "127.0.0.1"}), ("check_tcp", {"host": "127.0.0.1", "port": port}), ("check_http", {"url": f"http://127.0.0.1:{port}/private?token=supersecret"})]:
                    response = await session.call_tool(tool, args)
                    assert not response.is_error, response
                    assert response.structured_content["ok"]
                    assert response.structured_content["data"]["status"] == "PASS"
                    assert "supersecret" not in response.model_dump_json()
                    assert "/private" not in response.model_dump_json()

                response = await session.call_tool("diagnose_connection", {"target": "127.0.0.1", "port": port})
                report = response.structured_content["data"]
                assert response.structured_content["ok"]
                assert report["overall_status"] == "PASS"
                response = await session.call_tool("get_diagnostic_report", {"report_id": report["diagnostic_id"]})
                assert response.structured_content["data"]["diagnostic_id"] == report["diagnostic_id"]

                response = await session.call_tool("inspect_local_environment", {})
                assert response.structured_content["ok"]
                assert response.structured_content["data"]["checks"]["network"]["status"] == "not_checked"
                response = await session.call_tool("inspect_local_environment", {"local_network": True})
                assert response.structured_content["ok"], response
                context = response.structured_content["data"]["local_network"]
                assert set(context) == {"hostname", "interfaces", "routes", "proxies"}
                assert context["interfaces"]["status"] in ("available", "unavailable")

                invalid = await session.call_tool("check_http", {"url": "https://user:supersecret@example.com/?token=supersecret"})
                assert not invalid.structured_content["ok"]
                assert invalid.structured_content["error"]["code"] == "invalid_input"
                assert "supersecret" not in invalid.model_dump_json()

                # SDK-level schema errors must not echo invalid argument values.
                invalid_type = await session.call_tool("check_tcp", {"host": "127.0.0.1", "port": "supersecret"})
                assert invalid_type.is_error
                assert "supersecret" not in invalid_type.model_dump_json()
                invalid_url_type = await session.call_tool("check_http", {"url": {"token": "supersecret"}})
                assert invalid_url_type.is_error
                assert "supersecret" not in invalid_url_type.model_dump_json()
                missing = await session.call_tool("check_tcp", {"host": "127.0.0.1"})
                assert missing.is_error
                invalid_method = await session.call_tool("check_http", {"url": "http://127.0.0.1:1/", "method": "POST"})
                assert invalid_method.is_error
                tls = await session.call_tool("check_tls", {"host": "127.0.0.1", "port": port, "timeout": 1})
                assert tls.structured_content["ok"]
                assert tls.structured_content["data"]["status"] in ("FAIL", "UNKNOWN")
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as errors:
        run(exercise(errors))
        errors.seek(0)
        assert "supersecret" not in errors.read()


def test_stdio_invalid_and_missing_report_no_sensitive_values():
    async def exercise(errors):
        async with stdio_client(server_params(), errlog=errors) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=20) as session:
                await session.initialize()
                response = await session.call_tool("get_diagnostic_report", {"report_id": "supersecret"})
                assert response.structured_content["error"]["code"] == "invalid_input"
                assert "supersecret" not in response.model_dump_json()
                response = await session.call_tool("get_diagnostic_report", {"report_id": "00000000-0000-0000-0000-000000000001"})
                assert response.structured_content["error"]["code"] == "report_not_found"
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as errors:
        run(exercise(errors))
        errors.seek(0)
        assert "supersecret" not in errors.read()


def test_stdio_aws_tools_without_credentials_or_external_access(tmp_path):
    async def exercise():
        empty = str(tmp_path / "missing")
        # The SDK stdio client inherits only its documented safe environment;
        # do not set AWS_PROFILE to an empty string, which is a named profile.
        env = {"AWS_EC2_METADATA_DISABLED": "true", "AWS_SHARED_CREDENTIALS_FILE": empty, "AWS_CONFIG_FILE": empty, "BOTO_CONFIG": empty}
        params = StdioServerParameters(command=sys.executable, args=["-m", "pathdoctor.cli", "mcp"], env=env)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=30) as session:
                await session.initialize()
                identity = await session.call_tool("inspect_aws_identity", {"region": "us-east-1", "timeout": 10})
                assert identity.structured_content["ok"], identity
                checks = {c["check_id"]: c for c in identity.structured_content["data"]["checks"]}
                assert checks["aws.credentials"]["error_category"] == "missing_credentials"
                network = await session.call_tool("inspect_aws_network", {"instance_id": "i-0123456789abcdef0", "db_identifier": "sample-db", "region": "us-east-1", "timeout": 10})
                assert network.structured_content["ok"], network
                network_checks = {c["check_id"]: c for c in network.structured_content["data"]["checks"]}
                assert network_checks["aws.flow_logs"]["status"] == "SKIPPED"
                result = await session.call_tool("diagnose_ec2_rds", {"instance_id": "i-0123456789abcdef0", "db_identifier": "sample-db", "region": "us-east-1", "timeout": 10, "probe_from_current_host": True})
                assert result.structured_content["ok"], result
                report = result.structured_content["data"]
                assert report["overall_status"] == "WARNING"
                assert next(c for c in report["checks"] if c["check_id"] == "current_host.probe")["status"] == "SKIPPED"
                cached = await session.call_tool("get_diagnostic_report", {"report_id": report["diagnostic_id"]})
                assert cached.structured_content["data"]["diagnostic_id"] == report["diagnostic_id"]
    run(exercise())


@pytest.mark.parametrize("cancel", [False, True])
def test_timeout_and_cancellation_hold_slot_until_worker_finishes(monkeypatch, cancel):
    async def exercise():
        finished = asyncio.Event()
        class Stdin:
            closed = False
            def write(self, data):
                assert data.endswith(b"\n")
            async def drain(self):
                pass
            def close(self):
                self.closed = True
        class Stdout:
            async def read(self):
                await finished.wait()
                return b'{}'
        class Process:
            returncode = None
            stdin = Stdin()
            stdout = Stdout()
            async def wait(self):
                self.returncode = 0
                return 0
        process = Process()
        async def spawn(*args, **kwargs):
            return process
        monkeypatch.setattr(mcp_server.asyncio, "create_subprocess_exec", spawn)
        task = asyncio.create_task(mcp_server._invoke("check_tcp", {}, 10 if cancel else 0.05))
        if cancel:
            await asyncio.sleep(0.02)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            result = await task
            assert not result.ok and result.error.code == "timeout"
        assert process.stdin.closed
        assert mcp_server._active == 1  # No new work can replace an unfinished worker.
        finished.set()
        await asyncio.gather(*list(mcp_server._cleanup_tasks))
        assert mcp_server._active == 0
    run(exercise())


def test_cancellation_stops_later_local_checks(monkeypatch):
    from pathdoctor import engine
    from pathdoctor.models import CheckResult, Request
    now = datetime.now(timezone.utc)
    cancelled = False
    calls = []
    def check(category, request):
        nonlocal cancelled
        calls.append(category)
        cancelled = True
        return CheckResult(check_id=category, category=category, target="127.0.0.1:443", status=Status.PASS, started_at=now, completed_at=now, duration_ms=0)
    monkeypatch.setattr(engine, "run_check", check)
    result = engine.diagnose(Request(target="127.0.0.1", port=443, tls=True), should_cancel=lambda: cancelled)
    assert calls == ["dns"]
    assert result.overall_status == Status.WARNING


def test_real_cancelled_worker_finishes_current_bounded_check():
    import threading
    from pathdoctor.models import Request
    started, release = threading.Event(), threading.Event()
    class SlowHandler(BaseHTTPRequestHandler):
        def do_HEAD(self):
            started.set()
            release.wait(8)
        def log_message(self, *args):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    async def exercise():
        request = Request(target=f"http://127.0.0.1:{server.server_address[1]}/", timeout=3)
        task = asyncio.create_task(mcp_server._invoke("check_http", {"request": request.model_dump()}, 10))
        assert await asyncio.to_thread(started.wait, 6)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert mcp_server._active == 1
        await asyncio.wait_for(asyncio.gather(*list(mcp_server._cleanup_tasks)), timeout=7)
        assert mcp_server._active == 0
    try:
        run(exercise())
    finally:
        release.set()
        server.shutdown()
        server.server_close()
        thread.join()


def test_concurrency_limit_returns_busy():
    async def exercise():
        previous = mcp_server._active
        mcp_server._active = mcp_server.MAX_CONCURRENT
        try:
            result = await mcp_server._invoke("check_tcp", {}, 1)
            assert result.error.code == "busy"
        finally:
            mcp_server._active = previous
    run(exercise())


def test_response_envelope_rejects_inconsistent_states():
    with pytest.raises(ValueError):
        mcp_server.ToolResponse(ok=True, data=None)
    with pytest.raises(ValueError):
        mcp_server.ToolResponse(ok=False, data={"secret": "value"})


def test_report_cache_is_bounded_and_expires(monkeypatch):
    now = datetime.now(timezone.utc)
    def report(identifier):
        return Report(pathdoctor_version="test", diagnostic_id=identifier, timestamp=now, environment="test", source="test", destination="127.0.0.1:1", overall_status=Status.UNKNOWN, checks=[], findings=[], duration_ms=0).model_dump(mode="json")
    mcp_server._reports.clear()
    monkeypatch.setattr(mcp_server, "MAX_REPORTS", 2)
    for value in ("00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002", "00000000-0000-0000-0000-000000000003"):
        mcp_server._save_report(report(value))
    assert len(mcp_server._reports) == 2
    assert "00000000-0000-0000-0000-000000000001" not in mcp_server._reports
    monkeypatch.setattr(mcp_server, "REPORT_TTL_SECONDS", 0)
    mcp_server._prune_reports()
    assert not mcp_server._reports
