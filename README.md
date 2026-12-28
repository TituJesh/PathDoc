<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/pathdoc.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/pathdoc-black.svg">
    <img src="docs/assets/pathdoc-black.svg" width="68" height="68" alt="">
  </picture><br>
  PathDoc
</h1>

<p align="center">
  <strong>Stop guessing. Start diagnosing.</strong><br>
  Trace a connection from DNS to HTTP with evidence at each step.
</p>

<p align="center">
  <a href="https://pypi.org/project/PathDoc/"><img src="https://img.shields.io/pypi/v/pathdoc?color=0f766e" alt="PathDoc on PyPI"></a>
  <a href="https://pypi.org/project/PathDoc/"><img src="https://img.shields.io/badge/python-3.11%2B-2563eb" alt="Python 3.11 or newer"></a>
  <a href="https://github.com/TituJesh/PathDoc/actions/workflows/ci.yml"><img src="https://github.com/TituJesh/PathDoc/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI on main"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-475569" alt="MIT license"></a>
</p>

## Quick start

Install [PathDoc 0.1.0](https://pypi.org/project/PathDoc/0.1.0/) with Python 3.11+ in a virtual environment.

```bash
pip install pathdoc
pathdoc check https://pypi.org/project/PathDoc/
```

PathDoc checks DNS, TCP, TLS certificates and HTTP responses separately. Add `--json` for scripts or `--format markdown` for a report.

Try `pathdoc doctor` to check your setup. [More CLI examples](docs/USAGE.md#local-checks)

## Reading a report

Here's an excerpt from checking a missing page on a local server.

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

**The server answered.** TCP succeeded and HTTP returned 404. Check the URL and application routes first.

[Reproduce this example](docs/USAGE.md#reproduce-an-http-warning) · [Statuses, confidence and exit codes](docs/USAGE.md#reading-the-evidence)

<a name="diagnose-docker-connectivity"></a>
<a name="docker-diagnostics"></a>

## More checks

| Environment | What you can do |
| --- | --- |
| [Your machine](docs/USAGE.md#network-context) | Ping a host, trace hops and inspect local network settings. |
| [Docker](docs/USAGE.md#docker-diagnostics) | Compare host and container results. Probes require privileged Docker access and Python 3 in the container. |
| [AWS](docs/AWS.md) | Inspect EC2 and RDS network settings with read-only APIs. Configuration alone cannot confirm packet delivery. |
| [AI agents](docs/MCP.md) | Run checks through a local MCP server with your permissions. Named clients remain unverified. |

**Test only authorized targets.** Redirects can contact other hosts. Keep secrets out of URLs and [review reports](docs/USAGE.md#limits-and-safety) before sharing.

## Guides and community

[Usage guide](docs/USAGE.md) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Architecture](docs/ARCHITECTURE.md) · [Changelog](CHANGELOG.md)

Found a misleading diagnosis? [Open an issue](https://github.com/TituJesh/PathDoc/issues) with a sanitized example or [contribute a fix](CONTRIBUTING.md). Please [report vulnerabilities privately](SECURITY.md).

[GitHub](https://github.com/TituJesh/PathDoc) · [Code of conduct](CODE_OF_CONDUCT.md) · [MIT license](LICENSE)
