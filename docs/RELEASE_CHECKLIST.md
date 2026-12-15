# Release checks and roadmap

PathDoc is pre-release. A successful local check or CI configuration does not authorize publishing. Maintainers decide the first release scope and publication separately.

## Current evidence

- Windows 11, Python 3.14: the hash-locked full suite reported 112 passed, including two tests against an existing Python-equipped Docker container.
- Linux amd64, Python 3.12 in a container: the hash-locked suite reported 112 passed, including both live tests against the existing Docker test fixture. This is not a native Linux host or multi-architecture validation.
- The AWS SDK is exercised with stubs and controlled local fixtures, not a live account. Named MCP clients have not been independently tested.
- CI is configured for Windows, macOS and Linux across Python 3.11–3.14, plus dependency, secret and image scans. These remote jobs have not been run and are not yet evidence of platform support.
- The final local Linux amd64 image uses a minimal non-root Python 3.13 runtime with no Perl. Docker Scout on 2026-12-15 reported **0 critical, 0 high, 0 medium and 0 low** findings for image digest `sha256:08e07548b4fb96b5896c02b4498a8dfaa09115a7f8ede6752db8383e33177131`. The earlier Debian Perl finding, [CVE-2026-148636](https://security-tracker.debian.org/tracker/CVE-2026-148636), was reported against the former runtime; that runtime is no longer used. Scans are point-in-time checks and do not prove an image is vulnerability-free. Trivy and Scout results may differ.
- The temporary Debian builder still contains the Perl base package; the affected `CPAN::Meta::YAML` module was not found in the tested builder. The builder is not included in the final image, but build-stage dependencies should also be reviewed and rescanned. Both image digests and Python distribution hashes are pinned; builds are not guaranteed bit-for-bit reproducible. Docker execution changes the source network namespace.
- A CycloneDX SBOM was generated for a Windows development environment; it describes that environment, not every optional dependency, every platform or the entire container. CI is configured to generate one for core Python dependencies. Scan images separately for OS packages.
- An attested local OCI archive passed internal digest and image-linkage checks for an SPDX SBOM and SLSA v1 provenance. The statements are unsigned; Docker Scout still reports them missing on the loaded local image. The no-copyleft policy also remains failed and requires a distribution decision. See the [image license and attestation review](IMAGE_SECURITY.md).

## Before any public release

1. Review this branch and obtain explicit approval for commits, push and publication separately.
2. Run the configured CI on the actual changes; investigate failures and validate intended OS, Python and architecture combinations.
3. Review dependency, secret and container scans, including any high or critical findings, with current databases. Refresh locks and base-image pins as needed.
4. Test AWS against explicitly authorized non-production resources; verify supported named MCP clients and document results if those claims are desired.
5. Establish a working private security-reporting channel. GitHub private reporting must be enabled by an administrator; it has not been verified here.
6. Verify package-name availability and ownership before any registry publication. Review release notes, artifacts, license, SBOM and upgrade/compatibility policy.

Future directions such as Kubernetes, additional cloud providers, EC2-origin execution and broader network analysis remain unimplemented. They need separate design and approval.
