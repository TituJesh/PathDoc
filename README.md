# PathDoc

**Stop guessing. Start diagnosing.**

PathDoc helps you investigate connectivity from your machine and, when supported, from a running Docker container. It records DNS, TCP, TLS and HTTP observations, explains what they show, and keeps uncertainty visible. Optional AWS and MCP integrations extend the same evidence-first approach to cloud configuration and local AI-agent workflows.

> **Early development:** Check [GitHub Releases](https://github.com/TituJesh/PathDoc/releases) for available release candidates. AWS investigations have been tested with mocked API responses and one authorized live configuration check; named MCP client applications have not been independently tested. Review the [limitations](#limits-and-safety) before relying on a result.

## What you can do

| Task | What PathDoc does | Important boundary |
| --- | --- | --- |
| Check a service | Runs local DNS and TCP checks; adds TLS and HTTP for HTTPS URLs. | Each check runs independently and can use a different address or network path. |
| Check ICMP or route hops | Runs opt-in `ping` or `trace` using available system utilities. | Missing replies and hops do not prove a service is unreachable or reveal a complete path. |
| Investigate a container | Inspects Docker network settings and runs DNS/TCP or URL-based TLS/HTTP probes inside an existing container. | The container needs Python 3; the probe may not run in the same environment as your application. |
| Compare host and container | Shows separate host and in-container DNS/TCP observations. | Differences are evidence to investigate, not proof of a root cause. |
| Inspect EC2 and RDS | Reads selected AWS identity, EC2, RDS and networking configuration. | Configuration does not prove packet delivery; EC2-origin execution is disabled. |
| Use an AI agent | Exposes implemented diagnostics through a local stdio MCP server. | Only trusted local clients should be allowed to run diagnostic tools. |

PathDoc works without an AI API, AWS account, or Docker for its local checks. Findings use `CONFIRMED`, `LIKELY`, `POSSIBLE`, or `UNKNOWN`; check results use `PASS`, `FAIL`, `WARNING`, `SKIPPED`, or `UNKNOWN`. A confirmed observation is not necessarily a confirmed root cause.

## Install from source

Use Python 3.11 or newer and Git:

```console
git clone https://github.com/TituJesh/PathDoc.git
cd PathDoc
python -m venv .venv
```

Activate the environment:

```powershell
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
```

```bash
# macOS / Linux
source .venv/bin/activate
```

Then install and check the command:

```console
python -m pip install .
pathdoc --help
pathdoc doctor
```

The preferred command is `pathdoc`; `pathdoctor` remains a compatibility alias. The Python import and existing `PATHDOCTOR_` environment variables retain their earlier names. Check [PyPI](https://pypi.org/project/PathDoc/) for available releases. When `0.1.0` is available, install it with `python -m pip install 'PathDoc==0.1.0'`; the earlier prerelease can be installed with `python -m pip install 'PathDoc==0.1.0rc1'`.

## Try a local diagnostic

In one terminal, start a test server:

```console
python -m http.server 8765 --bind 127.0.0.1
```

In another terminal with the environment activated:

```console
pathdoc check http://127.0.0.1:8765/ --json
```

The JSON report includes individual check results, evidence, findings and limitations. Stop the test server when finished. In a real local test against a temporary HTTP server, PathDoc produced this excerpt; the port was assigned dynamically:

```text
PathDoc: 127.0.0.1:55183 - PASS
CONFIRMED: A TCP connection was established from the local environment.
```

A successful local connection describes that source, destination and moment. It does not establish that another application or container can connect.

## Diagnose a service

Run these examples only against systems you are authorized to test:

```console
# DNS, TCP and TLS
pathdoc check example.com:443 --tls

# DNS, TCP, TLS and HTTP HEAD
pathdoc check https://example.com --timeout 10

# Machine-readable or shareable output
pathdoc check 127.0.0.1:5432 --json
pathdoc check "[::1]:5432" --format markdown
```

A `HOST:PORT` target runs DNS and TCP checks. `--tls` adds TLS validation; an HTTP or HTTPS URL adds an HTTP check, and HTTPS also adds TLS. HTTP uses `HEAD` by default; `--method GET` is available when appropriate. Redirects are followed up to three times by default; use `--max-redirects 0` to disable them. Each check has its own timeout, including worker startup, so the complete diagnosis can take longer than the timeout value.

The `check` command returns exit code **0** for PASS, **1** for FAIL or an inconclusive WARNING, and **2** for invalid CLI input. JSON is also printed for non-passing diagnostic results. Reports go to standard output; redirect them to a file when needed and review them before sharing.

`PATHDOCTOR_TIMEOUT` and `PATHDOCTOR_MAX_REDIRECTS` set defaults; command-line options take precedence. See `pathdoc check --help` for bounds and all options.

## Diagnose Docker connectivity

Install the optional Docker dependency from the checkout:

```console
python -m pip install ".[docker]"
pathdoc docker list
pathdoc docker inspect my-api --json
pathdoc docker check my-api postgres:5432
pathdoc docker compare my-api postgres:5432 --format markdown
pathdoc docker check my-api https://service.example.com/ --json
```

Choose an existing, non-production running container that already has a compatible `python3`. PathDoc uses Docker exec to run a fixed probe in that container; it does not install packages or create, remove, or reconfigure containers or networks. Host/port targets use DNS/TCP; HTTP(S) URLs use HTTP and, for HTTPS, TLS validation against the container's trust store. `compare` also runs separate local checks. Docker daemon access is highly privileged, and the Docker SDK's configured daemon may differ from the CLI's active context. A remote daemon means the selected container is remote while the host comparison remains local.

Container DNS, user identity, runtime, trust store and timing can differ from the application being investigated. Docker exec arguments can be visible to privileged Docker or container observers; do not put secrets in URLs. See the [Docker troubleshooting examples](docs/TROUBLESHOOTING.md#container-cannot-reach-postgresql) and [architecture notes](docs/ARCHITECTURE.md).

## Inspect AWS configuration

```console
python -m pip install ".[aws]"
pathdoc aws inspect --region us-east-1
pathdoc aws diagnose-rds --instance i-0123456789abcdef0 --db sample-db --region us-east-1 --json
```

Replace the identifiers with resources you are authorized to inspect. PathDoc uses the standard AWS credential chain and read-only API calls. It can show selected EC2, RDS, VPC, subnet, security-group, route-table and network ACL information, but it cannot prove EC2-to-RDS connectivity from configuration alone. `--probe-from-current-host` adds a real local DNS/TCP probe; it does not verify that the current host is the chosen EC2 instance.

The AWS adapter has been tested with mocked responses, not a live AWS account. See [AWS diagnostics](docs/AWS.md) for permissions, privacy and coverage limits.

## Connect an MCP client

```console
python -m pip install ".[mcp]"
pathdoc mcp
```

The server uses stdio and is launched by an MCP client; it is not an interactive shell. Install `.[mcp,docker]` or `.[mcp,aws]` when those optional tools are needed. The official SDK client/server transport has been exercised, but Claude Code, Cursor and other named clients have not been independently verified with PathDoc. See [MCP setup](docs/MCP.md) for example configurations, tool schemas, timeouts and security boundaries.

## Check your environment

```console
pathdoc doctor
pathdoc doctor --docker
pathdoc doctor --aws-credentials
pathdoc doctor --network example.com:443
pathdoc doctor --local-network --json
```

External checks are opt-in. `--docker` contacts the configured daemon; `--aws-credentials` invokes the AWS credential chain, which can run configured helpers or contact providers; `--network` probes the chosen target. `--local-network` collects the local hostname, interface names, indexes and supported addresses, route observations where supported, and proxy-setting presence without proxy URLs or credentials. Hostnames, interface addresses and routes can be sensitive. The default doctor check does not prove general internet access, Docker daemon access, or AWS permissions.

For authorized ICMP and hop observations, use `pathdoc ping example.com` or `pathdoc trace example.com --max-hops 10`. These use existing OS utilities and return unavailable when the utility is missing. Trace reports WARNING even when the utility completes, because its hops cannot prove a complete path; non-PASS results exit with code 1. These checks send network traffic and may be blocked or incomplete.

## Local container image

```console
docker build -t pathdoc:local .
docker run --rm pathdoc:local --help
```

The local image contains the core CLI and runs as a non-root user. It does not include the optional Docker, AWS or MCP dependencies. A diagnostic inside this image runs from the new container's network namespace: its `localhost` is not the host or another application's container. Check [GitHub Releases](https://github.com/TituJesh/PathDoc/releases) for published image details, [source and library replacement instructions](docs/LGPL_RELINKING.md), and [image security and licensing](docs/IMAGE_SECURITY.md) before distribution.

## How it fits together

```mermaid
flowchart LR
    User[CLI or trusted MCP client] --> Engine[Local diagnostic engine]
    Engine --> Local[Local DNS / TCP / TLS / HTTP]
    User --> Docker[Docker adapter: in-container DNS / TCP]
    User --> AWS[AWS adapter: read-only configuration]
    Local --> Report[Evidence and findings]
    Docker --> Report
    AWS --> Report
```

The core diagnostic engine does not require Docker, AWS or MCP. Provider-specific behavior, evidence limits and design decisions are described in [architecture](docs/ARCHITECTURE.md).

## Limits and safety

- Run checks only against systems you are authorized to test. Connections, HTTP requests and redirects can have side effects and contact additional hosts.
- DNS and TCP checks can resolve different addresses; network conditions, caches and timing can change between checks. A timeout or refusal does not by itself identify a firewall, route, service or root cause.
- HTTP uses direct connections rather than configured proxies, validates HTTPS using system trust, and retains only selected bounded response-header metadata, never response bodies. Certificate-chain detail is limited.
- Reports omit URL paths, queries, credentials and HTTP bodies, but can contain hostnames, IP addresses, DNS answers, timestamps and AWS infrastructure identifiers. Review output before sharing. URL paths and queries are still sent to the target.
- Docker exec runs a process in the selected container. Docker and AWS access have their own security implications; AWS credential providers may invoke local helpers. Read the [security policy](SECURITY.md), [AWS guide](docs/AWS.md) and [MCP guide](docs/MCP.md).
- Kubernetes, Azure, GCP, EC2-origin execution and full network-path proof are not implemented. Named MCP client compatibility and AWS behavior beyond the documented tests remain unverified.

## Development and project status

The [GitHub Actions candidate run](https://github.com/TituJesh/PathDoc/actions/runs/50081826155) passed 13 OS/Python test jobs, plus security, image and attestation-signing jobs for commit `d6978a1`. The matrix covered Python 3.11–3.14 on Windows, macOS and Ubuntu, and Python 3.15 on Ubuntu; live Docker tests ran against a Linux fixture. Other platforms, architectures and later changes need their own validation.

```console
python -m pip install --require-hashes -r requirements-lock.txt
python -m pip install --no-deps --no-build-isolation -e .
python -m pytest -q -rs
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and opt-in Docker tests, [troubleshooting](docs/TROUBLESHOOTING.md) for practical workflows, and the [release checklist](docs/RELEASE_CHECKLIST.md) for outstanding work. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md); community participation follows the [code of conduct](CODE_OF_CONDUCT.md).

## License

PathDoc is available under the [MIT License](LICENSE). The container includes third-party components with their own licenses; see the [image review](docs/IMAGE_SECURITY.md).
