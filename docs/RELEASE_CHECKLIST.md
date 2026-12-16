# Release checks and roadmap

PathDoc is pre-release. A successful local check or CI configuration does not authorize publishing. Maintainers decide the first release scope and publication separately.

The draft candidate version is `0.1.0rc1`. It has not been published. The candidate commit passed the GitHub run below; later local follow-up changes have not yet run on GitHub.

## Current evidence

- Windows 11, Python 3.14: the local follow-up's hash-locked full suite reported 134 passed, including two tests against an existing Python-equipped Docker container.
- Linux amd64 containers, Python 3.12 and the candidate runtime's Python 3.15: the local follow-up's full suite reported 134 passed on each, including both live tests against the existing Docker test fixture. These are not native Linux host or multi-architecture validations.
- The AWS SDK is exercised with stubs and controlled local fixtures, not a live account. Named MCP clients have not been independently tested.
- The first GitHub Actions run failed Windows installation verification, macOS non-listening-socket assumptions and the image vulnerability gate. The [candidate run](https://github.com/TituJesh/PathDoc/actions/runs/49584920524) passed all 16 jobs, including 13 OS/Python test jobs, the security and image checks, and signed-archive verification. It tested Python 3.11–3.14 on Windows, macOS and Ubuntu, plus Python 3.15 on Ubuntu; live Docker tests ran against a Linux fixture. It covers that run's commit, not subsequent changes.
- GitHub Trivy reported **34 high-severity findings** in the earlier Debian runtime, despite Docker Scout reporting none. The replacement local Linux amd64 candidate uses a non-root Wolfi Python 3.15 runtime without Perl; Trivy 0.77.0 reported zero high or critical findings for the final candidate image on 2026-12-15, using its locally cached database. This does not establish that it has no lower-severity findings or that future scans will pass. The earlier Perl finding, [CVE-2026-148636](https://security-tracker.debian.org/tracker/CVE-2026-148636), applied to a previous runtime.
- A separate Trivy scan found 48 high findings in the earlier Debian builder. The candidate replaces it with a pinned Wolfi Python builder; a local scan of the actual dependency-build stage on 2026-12-15 found zero high or critical findings with the cached database. Builder and runtime images should be rescanned before release. Both image digests and Python distribution hashes are pinned; builds are not guaranteed bit-for-bit reproducible. Docker execution changes the source network namespace.
- A CycloneDX SBOM was generated for a Windows development environment; it describes that environment, not every optional dependency, every platform or the entire container. CI is configured to generate one for core Python dependencies. Scan images separately for OS packages.
- GitHub private vulnerability reporting was enabled and its setting verified on 2026-12-15. Availability should be rechecked before publication.
- PyPI's public JSON API returned HTTP 404 for `pathdoc` on 2026-12-15. This does not reserve the name or establish that registration will be allowed; verify name availability and ownership before publication.
- Local source evidence includes 36 upstream archives with recorded hashes and 172 selected notice or source files. Two Wolfi packages have no source URL in their embedded records. Review the exact build recipes, corresponding source and package-specific notices before distribution; the collection is not legal clearance.
- A local OCI archive passed internal digest, image-linkage and statement-subject checks for an SPDX SBOM and SLSA v1 provenance. Scout recognized both when reading the OCI layout, and its supply-chain-attestation policy passed using a temporary localhost registry; Scout still reports them missing on the loaded image. The local BuildKit statements are unsigned. The successful GitHub candidate run separately signed and verified its OCI archive, not a registry image; a follow-up image-manifest signing workflow has not yet run. The owner permits copyleft components with review and notices; Scout's strict no-copyleft rule still fails, and source and notice obligations need review before distribution. See the [image license and attestation review](IMAGE_SECURITY.md).

## Before any public release

1. Review this branch and obtain explicit approval for commits, push and publication separately.
2. Run the configured CI on the release candidate; investigate failures and validate intended OS, Python and architecture combinations.
3. Review dependency, secret and container scans, including any high or critical findings, with current databases. Refresh locks and base-image pins as needed.
4. Test AWS against explicitly authorized non-production resources; verify supported named MCP clients and document results if those claims are desired.
5. Recheck the private security-reporting setting and maintainer response arrangements before publication.
6. Verify package-name availability and ownership before any registry publication. Review release notes, artifacts, license, SBOM and upgrade/compatibility policy.

Future directions such as Kubernetes, additional cloud providers, EC2-origin execution and broader network analysis remain unimplemented. They need separate design and approval.
