# MCP server

PathDoc provides an optional local stdio server using the [official MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk). Install from this checkout:

```console
python -m pip install ".[mcp]"
pathdoc mcp
```

The command speaks MCP JSON-RPC on standard input/output; it is meant to be launched by a client, not used as an interactive shell. If Docker tools are needed, install `python -m pip install ".[mcp,docker]"` and configure a trusted Docker daemon. Without the extra, the MCP command returns an actionable error on stderr; ordinary local CLI checks remain available.

## Client configuration examples

The stdio transport and field layouts below follow the current [MCP transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), [Claude Code instructions](https://code.claude.com/docs/en/mcp), and [Cursor's MCP guide](https://cursor.com/guides/coding-agent-mcp). The SDK client/server transport has been tested; **Claude Code and Cursor themselves have not been tested with PathDoc**. Check each client's documentation and connection status before claiming compatibility. Use an absolute path to the installed executable if it is not on the client's PATH.

Claude Code example:

```console
claude mcp add --transport stdio pathdoc -- pathdoc mcp
```

Cursor example, for `.cursor/mcp.json` or the user's `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "pathdoc": {
      "command": "pathdoc",
      "args": ["mcp"]
    }
  }
}
```

For another stdio-capable client, start the same `pathdoc` command with `mcp` as its one argument and let the client manage stdin/stdout. Do not enable a public or remote diagnostic endpoint. Avoid embedding credentials in client configuration, tool arguments or URLs. A URL query is sent to its target even though the report omits it; clients and systems outside PathDoc may retain inputs or logs.

## Tools and results

The server exposes `diagnose_connection`, `check_dns`, `check_tcp`, `check_tls`, `check_http`, `inspect_local_environment`, `inspect_docker`, `diagnose_docker_connection`, `diagnose_docker_web`, `inspect_aws_identity`, `inspect_aws_network`, `diagnose_ec2_rds` and `get_diagnostic_report`. Docker and AWS tools degrade to structured unavailable/error results if optional dependencies, daemon access, credentials or permissions are missing. `diagnose_docker_connection` checks DNS/TCP; `diagnose_docker_web` checks HTTP and HTTPS/TLS, with optional host comparisons. Docker exec arguments can expose URL paths and queries to privileged observers, so do not put secrets in URLs. AWS tools inspect configuration and can optionally probe from the current host. EC2-origin execution is disabled. See [AWS diagnostics](AWS.md) for permissions, side effects and limitations.

For example, an agent can call `diagnose_connection` with `{"target": "127.0.0.1", "port": 5432}`, or `diagnose_docker_connection` with `{"container": "my-api", "host": "postgres", "port": 5432, "compare": true}`. A successful full diagnosis includes `data.diagnostic_id`; pass that value as `report_id` to `get_diagnostic_report` in the same server process. The local environment tool resolves `localhost` with the system resolver; depending on OS configuration, that lookup itself may consult a DNS server. Pass `{"local_network": true}` to opt in to interface names, supported routes and proxy-setting presence; these results can contain sensitive network identifiers. See [architecture](ARCHITECTURE.md) for platform limitations.

Each tool publishes bounded input and output schemas. Structured results use an envelope with `schema_version`, `ok`, `data`, `error` and `limitations`. `ok` means the tool returned a diagnostic result, not that the network check passed: inspect `data.status` or `data.overall_status`. Invalid protocol-level arguments may instead produce a standard MCP `isError` response. Version 1.0 is an initial schema, not a release compatibility guarantee.

Full diagnostic reports are held only in the current server process, for at most 15 minutes and at most 20 reports. `get_diagnostic_report` takes the report's `diagnostic_id`; restart, expiration or eviction makes it unavailable. Individual check results are not stored. Reports are not written to disk. This cache is process-local, not a cross-client persistent store, and reports can contain sensitive infrastructure identifiers.

## Bounds and safety

For local and Docker checks, the timeout parameter is per underlying check, greater than 0 and at most 30 seconds. Whole-tool deadlines are at most `min(120, timeout × N + 3)` seconds, where N is 4 for local full diagnosis, 3 for Docker comparison and 1 for a single check or Docker inspection; local environment inspection has a 10-second deadline, or 30 seconds with local network context. For AWS tools, the timeout covers AWS retrieval, with up to two additional current-host probes of at most 10 seconds each when explicitly requested; the MCP deadline adds three seconds of worker overhead. At most two worker operations run concurrently; additional operations receive a `busy` result. Each worker's JSON result is capped at 128 KiB; an MCP message may be larger because it can include both structured and text representations. The SDK's stdio message parser does not impose a PathDoc-specific input-byte limit. HTTP uses direct connections, validates TLS, and limits redirects; even HEAD or GET can have side effects. Docker exec can run a process in the selected container and requires privileged daemon access. AWS tools invoke the standard credential chain and read-only AWS operations.

On timeout or client cancellation, the server asks its worker to stop before starting another check. The currently running check may continue until its own bounded deadline, and its concurrency slot stays occupied until cleanup finishes. If the MCP server itself is abruptly terminated, or the Docker daemon fails during exec, immediate termination of descendant or remote processes cannot be guaranteed. Only connect a trusted local client, and use the same care as when running the CLI directly.
