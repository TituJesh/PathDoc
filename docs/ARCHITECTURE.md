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

Local checks run in bounded subprocesses. System resolution and direct DNS queries are distinct observations: hosts files, split DNS, caches, VPNs and search domains can make them disagree. TCP attempts use up to four system-resolved IPv4 or IPv6 addresses. TLS uses system trust and hostname validation. HTTP uses direct sockets and Python's standard library, permits HEAD or GET, limits redirects and stores only selected bounded response-header metadata, not response bodies. A raw host and port triggers DNS and TCP; TLS and HTTP require explicit options or a URL. A check timeout is inconclusive, and separate checks do not establish a single packet path.

Opt-in local context reports the hostname, interface names and indexes, supported interface addresses, presence of proxy settings without their values, and routes when platform tools are available. Interface addresses use `Get-NetIPAddress` on Windows or `ip` on Linux; names remain available when address collection fails. On Linux the route check uses the IPv4 main table; on Windows it uses `Get-NetRoute`, with an IPv4 `route print` fallback. Route output can be incomplete, particularly in localized fallback output, and macOS address and route inspection are unavailable. The command output is bounded and network data may contain sensitive addresses.

The opt-in `ping` and `trace` CLI commands use fixed argument lists for existing OS utilities with a validated target and bounded execution time. Ping reports an observed echo reply where confirmed. Trace parses only hop numbers and IP addresses and returns WARNING even when the utility completes: filtered, load-balanced or missing hops do not prove the complete path or application reachability. Missing utilities and command timeouts remain unavailable or inconclusive.

Reports can be rendered as terminal text, JSON or Markdown. The CLI writes them to standard output without automatically saving them. The MCP server holds up to 20 full reports in process memory for at most 15 minutes; it does not persist them to disk. Even sanitized reports can reveal hostnames, addresses and other infrastructure details.

## Docker

The optional Docker SDK adapter inspects selected network configuration and can execute fixed Python 3 DNS/TCP or URL-based TLS/HTTP probes in a running container that already has a compatible interpreter. It does not install packages or create, remove or reconfigure containers or networks. TLS validation uses the container's trust store. Only selected response-header metadata is returned; bodies and URL paths and queries are not included in reports. Docker exec arguments can still expose URL paths and queries to privileged Docker or container observers, so do not put secrets in URLs. The probe's user, resolver, environment and runtime may differ from the application's. Loopback addresses in the host and container can refer to different endpoints. Docker daemon access is highly privileged; see [Docker security](https://docs.docker.com/engine/security/) and the [README](../README.md#diagnose-docker-connectivity) for operational limitations.

## MCP

The optional [MCP SDK](https://github.com/modelcontextprotocol/python-sdk) adapter exposes implemented capabilities over stdio. It validates inputs and structured results, limits concurrent worker operations and keeps a bounded temporary report cache. A timeout or cancellation prevents subsequent checks from starting; an in-progress bounded check can continue until cleanup completes. Abrupt server or Docker daemon failure can prevent immediate termination of descendant or remote processes. See [MCP setup and safety](MCP.md).

## Boundaries and future work

No telemetry, automatic infrastructure changes, shell-interpolated local subprocesses or unrestricted public API are provided by default. Agent-requested network tests and Docker exec can still have side effects and use the invoking user's permissions. The current implementation does not support configured HTTP proxies, full certificate-chain reporting or persistent report storage. Cross-platform and third-party MCP client compatibility remain unverified beyond the environments identified in the README.

The optional AWS adapter separates read-only configuration observations from optional current-host probes and reports missing permissions. EC2-origin execution is disabled in this release; no SSM command is submitted. AWS configuration alone does not prove packet delivery. See [AWS diagnostics](AWS.md) for permissions, side effects and exact limitations.
