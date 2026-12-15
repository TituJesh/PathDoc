# Architecture

PathDoc is an early-stage connectivity diagnostic tool. The CLI and optional local stdio MCP server use the same diagnostic engine, Docker adapter and optional AWS configuration adapter. Other cloud providers and a web dashboard are not implemented.

```mermaid
flowchart LR
    CLI[CLI] --> Engine[Investigation engine]
    MCP[MCP stdio] --> Engine
    Engine --> Checks[DNS / TCP / TLS / HTTP]
    Engine --> Reason[Evidence-based rules]
    Engine --> Reports[Structured reports]
    Checks --> Local[Local system]
    Engine --> Docker[Optional Docker adapter]
    Engine --> AWS[Optional AWS observations]
```

## Diagnostic model

Pydantic models represent requests, checks, evidence, findings and reports. Each check records a status, timestamps, duration, observations, errors and limitations. Findings distinguish confirmed observations from possible causes and unknowns. A refused connection is an observed refusal; it does not prove which component refused it. Separate checks can use different addresses or paths. The report schema has a version but remains a draft and is not yet a release compatibility guarantee.

Local checks run in bounded subprocesses. System resolution and direct DNS queries are distinct observations: hosts files, split DNS, caches, VPNs and search domains can make them disagree. TCP attempts use up to four system-resolved IPv4 or IPv6 addresses. TLS uses system trust and hostname validation. HTTP uses direct sockets and Python's standard library, permits HEAD or GET, limits redirects and does not store response bodies or headers. A raw host and port triggers DNS and TCP; TLS and HTTP require explicit options or a URL. A check timeout is inconclusive, and separate checks do not establish a single packet path.

Reports can be rendered as terminal text, JSON or Markdown. The CLI writes them to standard output without automatically saving them. The MCP server holds up to 20 full reports in process memory for at most 15 minutes; it does not persist them to disk. Even sanitized reports can reveal hostnames, addresses and other infrastructure details.

## Docker

The optional Docker SDK adapter inspects selected network configuration and can execute a fixed Python 3 DNS/TCP probe in a running container that already has a compatible interpreter. It does not install packages or create, remove or reconfigure containers or networks. Docker exec runs a process inside the workload, and the probe's user, resolver, environment and runtime may differ from the application's. Loopback addresses in the host and container can refer to different endpoints. Docker daemon access is highly privileged; see [Docker security](https://docs.docker.com/engine/security/) and the [README](../README.md#docker-diagnostics) for operational limitations.

## MCP

The optional [MCP SDK](https://github.com/modelcontextprotocol/python-sdk) adapter exposes implemented capabilities over stdio. It validates inputs and structured results, limits concurrent worker operations and keeps a bounded temporary report cache. A timeout or cancellation prevents subsequent checks from starting; an in-progress bounded check can continue until cleanup completes. Abrupt server or Docker daemon failure can prevent immediate termination of descendant or remote processes. See [MCP setup and safety](MCP.md).

## Boundaries and future work

No telemetry, automatic infrastructure changes, shell-interpolated subprocesses or unrestricted public API are provided by default. Agent-requested network tests and Docker exec can still have side effects and use the invoking user's permissions. The current implementation does not support Docker TLS/HTTP probes, configured HTTP proxies, full certificate-chain reporting or persistent report storage. Cross-platform and third-party MCP client compatibility remain unverified beyond the environments identified in the README.

The optional AWS adapter separates configuration observations from current-host probes, uses read-only resource operations and reports missing permissions. It does not prove that traffic originated on the selected EC2 instance or that AWS configuration proves packet delivery. See [AWS diagnostics](AWS.md) for exact limitations.
