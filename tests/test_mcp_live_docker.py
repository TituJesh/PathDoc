"""Opt-in end-to-end MCP test using the user's selected existing container."""

import asyncio
import os
import sys

import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


@pytest.mark.skipif(not os.environ.get("PATHDOCTOR_DOCKER_TEST_CONTAINER"), reason="No existing Docker test container was explicitly selected")
def test_mcp_stdio_docker_inspection_and_real_probe():
    async def exercise():
        container = os.environ["PATHDOCTOR_DOCKER_TEST_CONTAINER"]
        params = StdioServerParameters(command=sys.executable, args=["-m", "pathdoctor.cli", "mcp"])
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=45) as session:
                await session.initialize()
                inspection = await session.call_tool("inspect_docker", {"container": container, "timeout": 15})
                assert inspection.structured_content["ok"], inspection
                assert inspection.structured_content["data"]["container"]["running"]
                result = await session.call_tool("diagnose_docker_connection", {"container": container, "host": "127.0.0.1", "port": 1, "timeout": 15, "compare": True})
                assert result.structured_content["ok"], result
                report = result.structured_content["data"]
                checks = {check["check_id"]: check for check in report["checks"]}
                assert checks["container.dns"]["status"] == "PASS"
                assert checks["container.tcp"]["status"] in ("PASS", "FAIL")
                stored = await session.call_tool("get_diagnostic_report", {"report_id": report["diagnostic_id"]})
                assert stored.structured_content["data"]["diagnostic_id"] == report["diagnostic_id"]
    asyncio.run(exercise())
