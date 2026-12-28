# Using PathDoc

[Quick start](../README.md#quick-start) · [Reports](#reading-the-evidence) · [Docker](#docker-diagnostics) · [AWS](#aws-diagnostics) · [MCP](#ai-agents-and-mcp) · [Safety](#limits-and-safety)

Only test targets you have permission to contact. Review [limits and safety](#limits-and-safety) before running probes or sharing reports.

## Local checks

Run `pathdoc --version` to see the installed version and `pathdoc --help` to list commands. The `pathdoctor` alias still works. Local checks need no Docker daemon, AWS account or AI service.

Can this machine reach PyPI? Start with port 443, then check PathDoc's project page.

```bash
pathdoc check pypi.org:443
pathdoc check https://pypi.org/project/PathDoc/ --timeout 10
```

The first command checks name resolution and TCP. The second also validates the TLS certificate and sends an HTTP `HEAD` request. Each check runs independently and can reach a different address.

```bash
pathdoc check pypi.org:443 --json
pathdoc doctor
```

JSON includes attempts, timings, findings and suggested next steps. `doctor` checks Python, dependencies and local resolution of `localhost`. An optional SDK can be missing while core checks still work.

### Service checks

```bash
pathdoc check pypi.org:443 --tls --format markdown
```

Add `--tls` to a host and port for a handshake without an HTTP request. Use brackets for IPv6, as in `[::1]:5432`. For URLs, `--method GET` switches from `HEAD` to `GET`. PathDoc follows up to three redirects by default. Set `--max-redirects 0` to stay on the original target.

Each local check gets its own timeout (default five seconds), including worker startup. A full run can take longer. CLI flags override `PATHDOCTOR_TIMEOUT` and `PATHDOCTOR_MAX_REDIRECTS`. See `pathdoc check --help` for bounds.

### Network context

```bash
pathdoc ping 127.0.0.1
pathdoc trace 127.0.0.1 --max-hops 10
pathdoc doctor --local-network --json
```

Replace loopback with an authorized host to observe a network path. Ping and trace use the system's `ping` and `tracert` or `traceroute`. Missing utilities can cause a skipped check. A completed trace still reports `WARNING` because routers may suppress replies or balance traffic across paths. A missing reply doesn't prove a service is down. Both commands exit with `1` for non-passing reports.

`pathdoc doctor --local-network` adds the hostname, interfaces, supported addresses and routes, and proxy presence without proxy values. Address and route collection is unavailable on macOS. External checks in `pathdoc doctor` are opt-in.

- `--network HOST:PORT` probes DNS and TCP for one target.
- `--docker` contacts the daemon selected by the Docker CLI.
- `--aws-credentials` checks credential discovery, which may run configured helpers. It excludes EC2 metadata and does not verify permissions.

## Reading the evidence

**Status describes the check. Confidence describes the finding.** PathDoc can confirm that a connection was refused without knowing which component refused it.

| Check status | What it tells you |
| --- | --- |
| `PASS` | The check met its success condition from this source at this time. |
| `FAIL` | The check observed a failure, such as a refused connection or rejected certificate. |
| `WARNING` | There is something to review, such as an HTTP 404 or incomplete hop data. |
| `SKIPPED` | The check did not run. Look for a missing prerequisite or a disabled capability. |
| `UNKNOWN` | The check could not establish a result. An expired worker deadline says nothing about whether a port is closed. |

Findings link back to the checks that support them. `CONFIRMED` describes a direct observation, `POSSIBLE` suggests a lead worth testing, and `UNKNOWN` means there is too little evidence to conclude. The schema also defines `LIKELY` for stronger inferences. The 0.1.0 rules do not emit it.

For example, if the TCP check could not resolve a name, verify the spelling and compare resolver results from the application's environment. Service reachability is still unknown. A refusal or timeout alone cannot identify a firewall, route or service as the cause.

**For scripts**, `pathdoc check` exits with `0` for an overall pass, `1` for failure or warning, and `2` for invalid input. JSON is still written to standard output on a diagnostic failure. Use `--format markdown` for a report with evidence and limitations. The report schema is versioned and may change.

### Reproduce an HTTP warning

In an empty directory, start a server bound to loopback.

```bash
python -m http.server 8765 --bind 127.0.0.1
```

In a second terminal with PathDoc installed, compare the missing path with the directory index.

```bash
pathdoc check http://127.0.0.1:8765/missing
pathdoc check http://127.0.0.1:8765/
```

Expect HTTP `404` and exit code `1` for the missing path, then HTTP `200` for the directory index. Stop the server with **Ctrl+C**.

## Optional integrations

### Docker diagnostics

Choose a running, non-production container with a compatible `python3`. Replace `my-api` and `postgres:5432` with your container and destination.

```bash
pip install "pathdoc[docker]"
pathdoc docker list
pathdoc docker inspect my-api --json
pathdoc docker check my-api postgres:5432
pathdoc docker compare my-api postgres:5432 --format markdown
```

`compare` runs separate host and container checks. Compare the addresses first, then the TCP attempts. A name like `postgres` may resolve only on the container network. Even matching addresses can point to different services when the address is loopback.

`check` and `compare` use Docker exec to run a fixed probe. Host and port targets use DNS and TCP. URLs use HTTP and, for HTTPS, TLS with the container's trust store. The probe's user, runtime, resolver and environment may differ from your app's. PathDoc doesn't install software or reconfigure containers or networks.

**Docker access is highly privileged.** The SDK may use a different daemon from the CLI. With a remote daemon the container probe runs remotely, while the host comparison runs on your machine. Privileged observers may see exec arguments. Keep secrets out of URLs.

[Docker troubleshooting](TROUBLESHOOTING.md#container-cannot-reach-postgresql) · [Probe limits](ARCHITECTURE.md#docker)

### AWS diagnostics

Use your own authorized EC2 instance ID, RDS DB instance identifier and region.

```bash
pip install "pathdoc[aws]"
pathdoc aws inspect --region us-east-1
pathdoc aws diagnose-rds --instance i-0123456789abcdef0 --db sample-db --region us-east-1 --json
```

PathDoc uses read-only AWS APIs. `inspect` checks caller identity and region. `diagnose-rds` reads selected EC2, RDS, VPC, subnet, security group, route table and network ACL settings. Review missing permissions before drawing conclusions. The standard AWS credential chain may contact providers or run configured helpers.

A matching rule cannot prove packet delivery. No connection probe runs by default. `--probe-from-current-host` adds DNS and TCP from **your machine**. PathDoc does not verify that it is the selected EC2 instance. EC2-origin execution is disabled. Flow Logs and Reachability Analyzer are outside the current checks.

Testing includes mocked responses and one authorized live configuration check without a connectivity probe. See [AWS permissions, coverage and limitations](AWS.md).

### AI agents and MCP

```bash
pip install "pathdoc[mcp]"
```

Configure a trusted local Model Context Protocol (MCP) client to launch `pathdoc mcp` over standard input and output. An agent can run `diagnose_connection`, then use `get_diagnostic_report` with the returned ID while the report is cached in that server process.

Tools run with your permissions. Only authorize targets you control or have permission to test. Install the Docker or AWS extra alongside MCP to enable access to those services.

The SDK transport has been tested. Named clients such as Claude Code and Cursor have not been independently verified. Review [client configuration, tools and safety](MCP.md) before granting an agent access.

## How it works

The CLI and local MCP server share the same diagnostic engine and optional adapters. For a local service check, the engine runs each probe in a separate worker with a deadline. The Docker adapter can run probes inside a container. The AWS adapter reads configuration through Boto3.

PathDoc records observations and errors, applies rules to the evidence and links findings to check IDs. The CLI renders reports as terminal text, JSON or Markdown. MCP tools return structured results. [See the architecture diagram](ARCHITECTURE.md).

## Limits and safety

- **Choose targets carefully.** Connections, HTTP requests and redirects can have side effects or contact additional hosts. Local HTTP checks connect directly, bypassing configured proxies. TLS uses system trust and reports limited certificate details.
- **Review reports before sharing.** HTTP reports omit bodies, URL paths and queries, but requests still send paths and queries to the server. Output can include hostnames, IP addresses, DNS answers, local routes, timestamps, selected headers and AWS identifiers.
- **Check from the right place.** Different addresses, caches, trust stores and timing can change results. PathDoc cannot prove a complete packet path. Kubernetes, Azure and Google Cloud adapters are not implemented.

The [0.1.0 release](https://pypi.org/project/PathDoc/0.1.0/) contains one Python wheel. The [local container build](TROUBLESHOOTING.md#run-the-cli-in-a-local-image) runs the core CLI in its own network namespace. Container and source distributions have [separate release checks](RELEASE_CHECKLIST.md).

## Install from a source checkout

With Git and Python 3.11+ installed, clone the repository and create a virtual environment.

```bash
git clone https://github.com/TituJesh/PathDoc.git
cd PathDoc
python -m venv .venv
```

Activate it with `.\.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` on macOS or Linux. Run `python -m pip install .` for the checkout, or follow the [contributor setup](../CONTRIBUTING.md) for an editable install with locked dependencies.
