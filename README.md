<h1 align="center">
  <img src="docs/assets/pathdoc.svg" width="84" height="84" alt=""><br>
  PathDoc
</h1>

<p align="center">
  <strong>Stop guessing. Start diagnosing.</strong><br>
  A connectivity diagnostic CLI for developers, cloud engineers and AI agents.<br>
  Check each layer from DNS to HTTP and see the evidence behind each finding.
</p>

<p align="center">
  <a href="https://pypi.org/project/PathDoc/"><img src="https://img.shields.io/pypi/v/pathdoc?color=0f766e" alt="PathDoc on PyPI"></a>
  <a href="https://pypi.org/project/PathDoc/"><img src="https://img.shields.io/badge/python-3.11%2B-2563eb" alt="Python 3.11 or newer"></a>
  <a href="https://github.com/TituJesh/PathDoc/actions/workflows/ci.yml"><img src="https://github.com/TituJesh/PathDoc/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI on main"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-475569" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#reading-the-evidence">Read a report</a> ·
  <a href="#optional-integrations">Integrations</a> ·
  <a href="docs/TROUBLESHOOTING.md">Troubleshooting</a> ·
  <a href="#contributing">Contribute</a>
</p>

## Install

Use **Python 3.11+** in a virtual environment. The current stable release is [**0.1.0** on PyPI](https://pypi.org/project/PathDoc/0.1.0/).

```bash
pip install pathdoc
pathdoc --version
pathdoc --help
```

Local checks need no Docker daemon, AWS account or AI service. `pathdoctor` still works as a CLI alias and remains the Python import name.

<details>
<summary>Install from a source checkout</summary>

With Git and Python 3.11+ installed, clone the repository and create a virtual environment.

```bash
git clone https://github.com/TituJesh/PathDoc.git
cd PathDoc
python -m venv .venv
```

Activate it with `.\.venv\Scripts\Activate.ps1` in PowerShell or `source .venv/bin/activate` on macOS or Linux. Run `python -m pip install .` for the checkout, or follow the [contributor setup](CONTRIBUTING.md) for an editable install with locked dependencies.

</details>

## Quick start

Can this machine reach PyPI? Start with port 443, then check PathDoc's project page. Only test targets you have permission to contact.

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

### What a warning looks like

Did the connection fail, or did the server answer with an error? This excerpt comes from PathDoc 0.1.0 checking a missing page on a local test server.

```text
PathDoc: 127.0.0.1:8765 - WARNING
+-------------------------------------------------------------------+
| Check | Status  | Observation                             | Error |
|-------+---------+-----------------------------------------+-------|
| dns   | PASS    | System resolution returned address(es). | -     |
| tcp   | PASS    | A TCP connection was established.       | -     |
| http  | WARNING | HTTP response status 404 received.      | -     |
+-------------------------------------------------------------------+
```

**The server answered.** Check the requested path and the application's routes first. Because the target was an IP address, the DNS row covers system resolution only. PathDoc skipped direct DNS queries.

<details>
<summary>Reproduce the 404 and compare it with a successful request</summary>

In an empty directory, start a server bound to loopback.

```bash
python -m http.server 8765 --bind 127.0.0.1
```

In a second terminal with PathDoc installed, compare the missing path with the directory index.

```bash
pathdoc check http://127.0.0.1:8765/missing
pathdoc check http://127.0.0.1:8765/
```

Expect exit code `1` for the warning and HTTP `200` for the directory index. Stop the server with **Ctrl+C**.

</details>

## What can I check?

| Question | Start here |
| --- | --- |
| Which addresses did my resolver return? Can I open a socket? | [DNS and TCP](#quick-start) |
| Does the certificate validate? What did the web server return? | [TLS and HTTP](#service-checks) |
| Is ICMP available? Which hops replied? | [Ping, trace and local context](#network-context) |
| Why does a service work on my host but fail in a container? | [Compare host and container](#docker-diagnostics) |
| What do the EC2 and RDS network settings show? | [Read AWS configuration](#aws-diagnostics) |
| Can a local agent run a check and retrieve the evidence? | [Connect over MCP](#ai-agents-and-mcp) |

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

## Optional integrations

<a name="diagnose-docker-connectivity"></a>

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

[Docker troubleshooting](docs/TROUBLESHOOTING.md#container-cannot-reach-postgresql) · [Probe limits](docs/ARCHITECTURE.md#docker)

### AWS diagnostics

Use your own authorized EC2 instance ID, RDS DB instance identifier and region.

```bash
pip install "pathdoc[aws]"
pathdoc aws inspect --region us-east-1
pathdoc aws diagnose-rds --instance i-0123456789abcdef0 --db sample-db --region us-east-1 --json
```

PathDoc uses read-only AWS APIs. `inspect` checks caller identity and region. `diagnose-rds` reads selected EC2, RDS, VPC, subnet, security group, route table and network ACL settings. Review missing permissions before drawing conclusions. The standard AWS credential chain may contact providers or run configured helpers.

A matching rule cannot prove packet delivery. No connection probe runs by default. `--probe-from-current-host` adds DNS and TCP from **your machine**. PathDoc does not verify that it is the selected EC2 instance. EC2-origin execution is disabled. Flow Logs and Reachability Analyzer are outside the current checks.

Testing includes mocked responses and one authorized live configuration check without a connectivity probe. See [AWS permissions, coverage and limitations](docs/AWS.md).

### AI agents and MCP

```bash
pip install "pathdoc[mcp]"
```

Configure a trusted local Model Context Protocol (MCP) client to launch `pathdoc mcp` over standard input and output. An agent can run `diagnose_connection`, then use `get_diagnostic_report` with the returned ID while the report is cached in that server process.

Tools run with your permissions. Only authorize targets you control or have permission to test. Install the Docker or AWS extra alongside MCP to enable access to those services.

The SDK transport has been tested. Named clients such as Claude Code and Cursor have not been independently verified. Review [client configuration, tools and safety](docs/MCP.md) before granting an agent access.

## How it works

The CLI and local MCP server share the same diagnostic engine and optional adapters. For a local service check, the engine runs each probe in a separate worker with a deadline. The Docker adapter can run probes inside a container. The AWS adapter reads configuration through Boto3.

PathDoc records observations and errors, applies rules to the evidence and links findings to check IDs. The CLI renders reports as terminal text, JSON or Markdown. MCP tools return structured results. [See the architecture diagram](docs/ARCHITECTURE.md).

## Limits and safety

- **Choose targets carefully.** Connections, HTTP requests and redirects can have side effects or contact additional hosts. Local HTTP checks connect directly, bypassing configured proxies. TLS uses system trust and reports limited certificate details.
- **Review reports before sharing.** HTTP reports omit bodies, URL paths and queries, but requests still send paths and queries to the server. Output can include hostnames, IP addresses, DNS answers, local routes, timestamps, selected headers and AWS identifiers.
- **Check from the right place.** Different addresses, caches, trust stores and timing can change results. PathDoc cannot prove a complete packet path. Kubernetes, Azure and Google Cloud adapters are not implemented.

The [0.1.0 release](https://pypi.org/project/PathDoc/0.1.0/) contains one Python wheel. The [local container build](docs/TROUBLESHOOTING.md#run-the-cli-in-a-local-image) runs the core CLI in its own network namespace. Container and source distributions have [separate release checks](docs/RELEASE_CHECKLIST.md).

## Contributing

Found a case where PathDoc points you in the wrong direction? [Open an issue](https://github.com/TituJesh/PathDoc/issues) with a sanitized command, your platform, the observed result and what you expected. A small reproducible test or a clearer troubleshooting example makes a useful first pull request.

The [contributor guide](CONTRIBUTING.md) covers setup and opt-in Docker tests. [CI](https://github.com/TituJesh/PathDoc/actions/workflows/ci.yml) runs the test suite on Windows, macOS and Ubuntu.

**Report vulnerabilities privately** using the [security policy](SECURITY.md). Keep credentials and infrastructure details out of public issues.

[GitHub](https://github.com/TituJesh/PathDoc) · [Code of conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)
