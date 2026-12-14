# Competitor analysis

Research snapshot: 2026-12-12. This is a targeted review of public project documentation and selected issue/advisory pages, not a code audit, hands-on benchmark, exhaustive issue review, or proof that any project is secure. Issue states and product features can change. No competitor code or documentation has been copied.

## Comparison

| Project | Documented product and installation | Architecture, applicability, and PathDoctor opportunity |
| --- | --- | --- |
| [Netshoot](https://github.com/nicolaka/netshoot) | A container image containing many network tools; Docker and Kubernetes usage examples. Published Linux amd64/arm64 images, with Alpine and Debian variants. | Tool collection, including a container-network-namespace mode. It gives an investigator powerful primitives, but its documented workflow relies on choosing and interpreting individual tools. PathDoctor can offer structured, bounded checks and evidence correlation. Its image includes multiple package sources and binaries; the project recommends pinning an image digest for persistent use. |
| [AWS Network MCP Server](https://github.com/awslabs/mcp/blob/main/src/aws-network-mcp-server/README.md) | Locally run MCP server for AWS networking; documented `uvx` setup, AWS credentials and IAM permissions. | Read-only AWS API investigations and flow-log tools. The README states that flow-log tools require appropriately configured CloudWatch Logs; it is not proof of live workload connectivity. PathDoctor can add source-side connection observations and local/container workflows, while clearly separating AWS configuration from packet delivery. |
| [Inspektor Gadget](https://github.com/inspektor-gadget/inspektor-gadget) | Linux and Kubernetes observability and troubleshooting; install/deployment instructions in its documentation. | [Gadgets](https://inspektor-gadget.io/docs/v0.55.0/reference/architecture/) package eBPF-based collection and processing. Powerful runtime evidence comes with Linux/kernel and privilege requirements; [requirements](https://inspektor-gadget.io/docs/main/reference/requirements/) describe limitations including rootless-container discovery for a particular hook. PathDoctor should start without kernel instrumentation and make missing evidence explicit. |
| [K9s](https://github.com/derailed/k9s) | Kubernetes terminal UI with binaries and package-manager installation on several OSes. | Interactive cluster management and extension/configuration, rather than an end-to-end local-to-cloud connectivity diagnosis. Its discoverable UI and wide installation choices are useful UX references; Kubernetes integration remains future scope. |
| [Network Doctor](https://github.com/heymaikol/network-doctor) | Cross-platform Go troubleshooting TUI, including interface, DNS, TCP, TLS, HTTP and proxy checks; `go install` and other installation options. | Closest direct overlap: guided plain-language diagnosis already exists, along with portable snapshots and comparison. The reviewed README does not establish equivalent Docker source-context or MCP workflows; that is a documentation observation, not a claim the project lacks them. Validate differentiation with real users before release. |
| [Trippy](https://github.com/fujiapple852/trippy) | Cross-platform terminal network tracing, with installation guide and protocol/path visibility. | Focuses on path and latency exploration; some modes require elevated privileges. PathDoctor should document probe permissions and never treat traceroute as proof of an end-to-end path. |

## Issue and security observations

- **Open user report, not independently verified:** [Network Doctor #531](https://github.com/heymaikol/network-doctor/issues/531) asks not to infer a missing TCP listener from connection refusal; [#530](https://github.com/heymaikol/network-doctor/issues/530) concerns interpreting unavailable interface inventory. These are directly relevant to wording and UNKNOWN handling. The reports do not establish current behavior across all versions.
- **Open user report, not independently verified:** [Inspektor Gadget #5917](https://github.com/inspektor-gadget/inspektor-gadget/issues/5917) reports DNS tracing going silent at scale. This motivates bounded resources, visible failures and long-running reliability tests; it is not a verified finding about PathDoctor.
- **Open user report, not independently verified:** [K9s #4248](https://github.com/derailed/k9s/issues/4248) requests fetching secret metadata rather than whole secret objects. Collect only fields needed and redact before persistence.
- **Security-related report, not independently verified:** [Netshoot #217](https://github.com/nicolaka/netshoot/issues/217) reports a vulnerable component. Applicability, versions, status and fixes have not been verified here. As observed on the review date, the [Netshoot](https://github.com/nicolaka/netshoot/security/advisories) and [K9s](https://github.com/derailed/k9s/security/advisories) repository advisory pages reported no published advisories; this is not evidence of absence of vulnerabilities or coverage of dependencies. The [AWS MCP repository security page](https://github.com/awslabs/mcp/security) covers many servers, so its advisories must not be attributed to the network server without checking affected packages and versions.
- **Confirmed defects:** none independently reproduced during this research. **Recurring issues:** no systematic issue sampling was performed, so recurrence is not established.

## Adoption and engineering implications

1. Deliver a useful local diagnostic with no account, then prove the host/container comparison against controlled fixtures before calling it a differentiator.
2. Use direct observations and explicit uncertainty; label a refusal as a refusal, not proof that a server is absent.
3. Show capabilities, permissions, missing evidence, execution source, time bounds and redaction limits. Minimize collected data rather than relying solely on a blacklist.
4. Publish truthful install and contribution guidance, stable output schemas, deterministic test fixtures and platform-specific limitations. Netshoot's extensive examples, K9s's broad install guidance, and Network Doctor's saved-report approach are useful references.
5. Run dependency, image and secret scans; review results rather than assuming a project's security status from an advisory page.

## Research limits

Installation, runtime behavior, tests, performance and security were not independently executed for competitors. Documentation was sampled rather than every dependency, test suite, contribution guideline and issue history being audited. Features, advisories, and issue status should be rechecked before release or comparative claims.
