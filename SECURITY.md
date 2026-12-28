# Security policy

PathDoc [0.1.0](https://pypi.org/project/PathDoc/0.1.0/) is published as a Python wheel. The project has no guaranteed support window or response time. Run diagnostics only against systems you are authorized to test. See [AWS permissions](docs/AWS.md), [MCP security](docs/MCP.md) and the [release checklist](docs/RELEASE_CHECKLIST.md).

## Reporting a vulnerability

Use **Report a vulnerability** on the repository's [Security Advisories page](https://github.com/TituJesh/PathDoc/security/advisories) for private disclosure. Private vulnerability reporting was verified enabled on 2026-12-15. If the button is unavailable, open a public issue asking for a private security contact **without including vulnerability details or sensitive data**. Do not publish proof-of-concept credentials or private infrastructure reports.

Describe the affected version, impact, minimal reproduction and any mitigations through the private channel once one is established. Maintainers can then coordinate investigation and disclosure; no response deadline is promised.

## Security boundaries

Network checks and redirects contact targets and may have side effects. Docker daemon access is highly privileged and Docker exec runs a process in the chosen container. AWS uses the standard credential chain, which can run configured credential helpers; AWS configuration checks are read-only but reports may reveal account and infrastructure details. The stdio MCP server should be used only by trusted local clients. Review reports before sharing.

Dependencies and container images must be re-audited before release; a scan is a point-in-time check and cannot prove absence of vulnerabilities.
