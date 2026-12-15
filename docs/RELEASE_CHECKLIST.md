# Release checks and roadmap

PathDoc is pre-release. A successful local check or CI configuration does not authorize publishing. Maintainers decide the first release scope and publication separately.

## Current evidence

- Windows 11, Python 3.14: the hash-locked full suite reported 120 passed, including two tests against an existing Python-equipped Docker container.
- Linux amd64 containers, Python 3.12 and the candidate runtime's Python 3.15: the full suite reported 120 passed on each, including both live tests against the existing Docker test fixture. These are not native Linux host or multi-architecture validations.
- The AWS SDK is exercised with stubs and controlled local fixtures, not a live account. Named MCP clients have not been independently tested.
- The first GitHub Actions run passed the four Linux Python jobs and the security job, but failed Windows installation verification, macOS non-listening-socket assumptions and the image vulnerability gate. Follow-up fixes are prepared locally but have not been rerun on GitHub. See the [run](https://github.com/TituJesh/PathDoc/actions/runs/49513791930).
- GitHub Trivy reported **34 high-severity findings** in the earlier Debian runtime, despite Docker Scout reporting none. The replacement local Linux amd64 candidate uses a non-root Wolfi Python 3.15 runtime without Perl; Trivy 0.77.0 reported zero high or critical findings for the candidate on 2026-12-15. This does not establish that it has no lower-severity findings or that future scans will pass. The earlier Perl finding, [CVE-2026-148636](https://security-tracker.debian.org/tracker/CVE-2026-148636), applied to a previous runtime.
- The temporary Debian builder is not included in the final image; build-stage dependencies should also be reviewed and rescanned. Both image digests and Python distribution hashes are pinned; builds are not guaranteed bit-for-bit reproducible. Docker execution changes the source network namespace.
- A CycloneDX SBOM was generated for a Windows development environment; it describes that environment, not every optional dependency, every platform or the entire container. CI is configured to generate one for core Python dependencies. Scan images separately for OS packages.
- A local OCI archive passed internal digest and image-linkage checks for an SPDX SBOM and SLSA v1 provenance. The statements are unsigned; Docker Scout still reports them missing on the loaded local image. A GitHub workflow to sign the archive and its SBOM is prepared but has not run. The owner permits copyleft components with review and notices; Scout's strict no-copyleft rule still fails, and source and notice obligations need review before distribution. See the [image license and attestation review](IMAGE_SECURITY.md).

## Before any public release

1. Review this branch and obtain explicit approval for commits, push and publication separately.
2. Run the configured CI on the actual changes; investigate failures and validate intended OS, Python and architecture combinations.
3. Review dependency, secret and container scans, including any high or critical findings, with current databases. Refresh locks and base-image pins as needed.
4. Test AWS against explicitly authorized non-production resources; verify supported named MCP clients and document results if those claims are desired.
5. Establish a working private security-reporting channel. GitHub private reporting must be enabled by an administrator; it has not been verified here.
6. Verify package-name availability and ownership before any registry publication. Review release notes, artifacts, license, SBOM and upgrade/compatibility policy.

Future directions such as Kubernetes, additional cloud providers, EC2-origin execution and broader network analysis remain unimplemented. They need separate design and approval.
