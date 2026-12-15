"""Exercise the installed MCP server outside the checkout's import path."""

import asyncio
import os
import socket
import subprocess
import sys
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from verify_installed import installed_python


def main():
    env_dir = Path(sys.argv[1]).resolve()
    scripts = env_dir / ("Scripts" if os.name == "nt" else "bin")
    python = installed_python(env_dir, windows=os.name == "nt")
    executable = scripts / ("pathdoc.exe" if os.name == "nt" else "pathdoc")
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    package = subprocess.run([str(python), "-c", "import pathdoctor; print(pathdoctor.__file__)"], cwd=env_dir, env=env, text=True, capture_output=True, timeout=10, check=True)
    package_path = Path(package.stdout.strip()).resolve()
    assert env_dir in package_path.parents
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]
    async def exercise():
        params = StdioServerParameters(command=str(executable), args=["mcp"], cwd=env_dir)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=30) as session:
                await session.initialize()
                assert "check_tcp" in {tool.name for tool in (await session.list_tools()).tools}
                response = await session.call_tool("diagnose_connection", {"target": "127.0.0.1", "port": port})
                assert response.structured_content["ok"]
                report = response.structured_content["data"]
                assert report["overall_status"] == "PASS"
                stored = await session.call_tool("get_diagnostic_report", {"report_id": report["diagnostic_id"]})
                assert stored.structured_content["data"]["diagnostic_id"] == report["diagnostic_id"]
                missing = await session.call_tool("inspect_docker", {"container": "pathdoctor-test"})
                assert missing.structured_content["error"]["code"] == "missing_docker_sdk"
                aws = await session.call_tool("inspect_aws_identity", {"region": "us-east-1", "timeout": 10})
                assert aws.structured_content["data"]["checks"][0]["error_category"] == "missing_aws_sdk"
    try:
        asyncio.run(exercise())
    finally:
        listener.close()
    print(f"Installed package loaded from: {package_path}")
    print("Installed MCP stdio handshake, local TCP diagnosis, report retrieval, and missing Docker/AWS handling passed.")


if __name__ == "__main__":
    main()
