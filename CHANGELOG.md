# Changelog

## [0.1.0](https://pypi.org/project/PathDoc/0.1.0/) (2026-12-28)

- Correct diagnostic guidance when the TCP check encounters a name-resolution error; service reachability remains unknown.

## 0.1.0rc1 (PyPI prerelease)

- Local DNS, TCP, TLS, HTTP, ICMP and traceroute checks, opt-in local network context, evidence-based reports, and JSON, Markdown and terminal output.
- Optional Docker inspection and in-container DNS/TCP or TLS/HTTP probes, local stdio MCP tools, and read-only AWS EC2/RDS configuration observations.
- Hash-locked development and core-container dependencies, contributor and security guidance, a local container build, and cross-platform CI checks with signed archive and image-manifest evidence.

The `0.1.0rc1` wheel is published on PyPI; no container release is implied by this entry. A single authorized live AWS configuration check has been exercised without a connectivity probe; it does not establish general AWS compatibility. See the release checklist for the tested platform matrix and remaining validation.
