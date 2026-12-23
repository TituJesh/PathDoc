# Container license and attestation review

This technical review concerns the pinned Linux amd64 candidate image. It is not a legal opinion or a guarantee that all redistribution obligations have been met. Rebuilds and new versions require renewed review.

## License and notice review

PathDoc's own code is MIT licensed. At the owner's direction, the project can use GPL, LGPL and MPL components with documented review and notices. This is a change from a strict no-copyleft policy: Docker Scout's default **No copyleft licenses** rule still fails. It reported 21 package/license matches for the loaded candidate and 42 for the same image accessed through a local registry, reflecting different package identifiers in the analyzed metadata. We do not suppress those results or represent the image as copyleft-free.

The refreshed candidate's embedded SPDX metadata lists 35 Wolfi packages. The [versioned technical inventory](../licenses/runtime-inventory.json) also records 13 installed Python packages and available upstream source archive URLs. New image builds bundle this inventory and `scripts/check_image_licenses.py --require-bundled-inventory` verifies that it matches the baseline and exported package metadata; changes require review. This checks metadata, not legal compliance or whether a source offer is sufficient.

The rebuilt local candidate includes 35 Wolfi package SPDX files, selected common GPL/LGPL/MPL, Apache and BSD license texts, the GCC runtime exception, available Python dependency notices, Python package metadata and PathDoc's own license. Both architecture variants matched the updated `upstream-notices.zip` containing 187 selected upstream notice and source files with their collection manifest. The [notice](../licenses/NOTICE.md) records their limitations; they do not replace package-specific obligations. Important findings:

- `gdbm`, `readline` and `xz` have GPL identifiers in the embedded metadata; glibc uses LGPL, and the certificate bundle and `zlib` include MPL metadata. Some package records list multiple licenses for different source files.
- The `libgcc` and `libstdc++` metadata includes GPL-3.0-or-later with the GCC exception. The image now includes the exception text copied from the referenced GCC source. Assess the actual binaries and applicable terms before distribution.
- `markdown-it-py` and `mdurl` do not provide a top-level `License-Expression` or `License` metadata field. Their package classifiers identify MIT, and the included license texts contain the MIT permission grant. The inventory preserves `NOASSERTION` rather than inferring an SPDX declaration.
- The `wolfi-baselayout` and `wolfi-openssl-cbom` SPDX records do not provide a source archive URL. Matching public source companions were later located and checked against installed package control records; see the [license review](LICENSE_REVIEW.md). Confirm applicable copyright notices and any source-offer obligations before distributing an image.
- Four new PQC metapackages contain only SPDX metadata according to the package database. One declares `LicenseRef-scancode-ietf`, whose extracted text is a placeholder; see the [license review](LICENSE_REVIEW.md) for the outstanding terms review.

To collect the files actually present and compare the metadata:

```console
python scripts/export_image_licenses.py pathdoc:local image-licenses.zip
python scripts/check_image_licenses.py image-licenses.zip licenses/runtime-inventory.json
python scripts/check_image_licenses.py image-licenses.zip licenses/runtime-inventory.json --require-bundled-notices licenses/upstream-notices.zip
python scripts/collect_image_sources.py licenses/runtime-inventory.json source-evidence
python scripts/verify_source_bundle.py source-evidence licenses/runtime-inventory.json image-licenses.zip --verify-pypi
python scripts/extract_source_notices.py source-evidence licenses/runtime-inventory.json image-licenses.zip upstream-notices.zip
```

The collector downloads upstream archives into a new or empty local directory. It records their hashes and verifies Python source archives against PyPI metadata. On 2026-12-15, a local run collected 36 archives: 23 unique Wolfi source URLs and 13 Python source distributions. The refreshed inventory retains those URLs and adds four metadata-only packages without source URLs, bringing the total with no recorded URL to six. The offline verifier detects changed or missing files and checks source SHA-256 values where present in the image's SPDX records; `--verify-pypi` also rechecks Python URLs and hashes online. Two Wolfi source archives match SPDX checksums; the other Wolfi hashes were computed after download and are not independently authenticated by the inventory.

The notice extractor collects possible license, copyright and notice files by filename, the certificate bundle's `certdata.txt` with its MPL header, and libuuid source files with their copyright headers, without unpacking their paths onto the filesystem. The updated local run collected 187 files, with at least one selected file from each archive. This is an incomplete search, and package copyright statements may appear in other files. Inspect the archive and its manifest before relying on it.

This material is evidence for a distribution review, not legal clearance or proof that patches, build instructions, copyright notices or a corresponding-source offer are complete. The [license review](LICENSE_REVIEW.md) records the remaining package-specific and distribution decisions.

For `0.1.0rc1`, the planned recipient locations are the release's [amd64 source bundle](https://github.com/TituJesh/PathDoc/releases/download/v0.1.0rc1/pathdoc-0.1.0rc1-sources-amd64.zip) and [arm64 source bundle](https://github.com/TituJesh/PathDoc/releases/download/v0.1.0rc1/pathdoc-0.1.0rc1-sources-arm64.zip). These are planned locations, not proof that the files are currently published or sufficient. Complete the package-specific review and verify public access before distributing the image.

## Attestations

The image job exports an OCI archive with BuildKit SLSA v1 provenance and an SPDX SBOM, using pinned builder and SBOM generator images. It checks metadata blob digests and BuildKit's attestation-manifest reference to the image manifest, then runs real TLS checks on the image loaded from that archive.

The local OCI archive contains both statements. The verifier checks manifest and statement digests, the image-manifest reference and each in-toto subject, but does not verify signatures. Docker Scout 1.26.0 reports both attestations missing when evaluating the loaded local image. When given the OCI layout, Scout's quick view recognized both; when the same image was copied to a temporary localhost-only registry, Scout's **Supply chain attestations** policy passed. The temporary registry was stopped after the check. The overall default policy still failed on copyleft and on Scout's base-distribution allowlist for Wolfi. These are presence checks, not signature verification. See Docker's [attestation storage](https://docs.docker.com/build/metadata/attestations/attestation-storage/) and [image-store limitations](https://docs.docker.com/build/metadata/attestations/).

To repeat the local checks, build an OCI archive with both BuildKit attestations and run:

```console
python scripts/check_scout_attestations.py image.oci.tar
python scripts/check_scout_registry.py image.oci.tar --oras /path/to/oras
python scripts/check_scout_registry.py image.oci.tar --oras /path/to/oras --policy-config policies/scout.json
```

The second check needs Docker, Docker Scout and ORAS. It starts a short-lived registry with its host port bound to localhost, copies the verified image into it and evaluates Scout's policies for each verified platform. Other containers on the same Docker network may be able to reach that temporary registry. The check reports other policy failures and does not publish an image to a public registry.

The optional [project Scout configuration](../policies/scout.json) allows the selected `cgr.dev/chainguard/python` image name and Wolfi rolling distribution in the base-image policy; the exact builder and runtime digests are still pinned in the Dockerfile. In the local test this resolved the base-allowlist finding while leaving the copyleft policy enabled and failing. It is a project-specific allowlist, not a pass of Scout's default policy or legal approval of the licenses.

On 2026-12-17, the earlier pinned runtime failed Scout's stale-base policy. The refreshed release-candidate OCI archive, using Chainguard's then-current builder and runtime digests, passed Scout's SBOM/provenance presence and current-base policies in a temporary local registry; the copyleft policy still failed. Its four new PQC metadata packages and changed OpenSSL revision require the source and notice review described above. Matching OpenSSL source inputs were subsequently checked against the installed package records. Local BuildKit statements are unsigned. Recheck before release; a rolling image can become stale again.

On 2026-12-21, Scout again flagged the earlier runtime digest as stale. The Dockerfile now pins the then-current runtime digest; its only installed package changes are the two `ncurses` records described in the [license review](LICENSE_REVIEW.md). A locally built multi-platform OCI archive passed Scout's current-base and attestation-presence checks for both architectures in a temporary localhost registry, using the project-specific Wolfi allowlist. Trivy scans of the corresponding local images reported zero high or critical findings on each architecture; arm64 was emulated. Scout's no-copyleft policy still failed, and the local BuildKit statements were unsigned. These results do not verify a final registry image or settle license obligations.

Scout's default policy also rejects Wolfi rolling as unapproved; the project-specific allowlist above explicitly accepts that distribution. Neither policy setting proves that a base image has no vulnerabilities.

On 2026-12-23, Scout reported the previous runtime digest as stale again. The runtime pin was updated after the owner selected a refresh. The changed glibc and OpenSSL package identities, source comparisons and replacement tests are recorded in the [license review](LICENSE_REVIEW.md). Local OCI attestations are unsigned; the exact published image still needs its own scans and registry signature checks.

The [GitHub Actions candidate run](https://github.com/TituJesh/PathDoc/actions/runs/49776601933) generated GitHub/Sigstore-signed provenance and SPDX 2.3 SBOM attestations for both its OCI archive and exact platform image manifest bytes. All four saved bundles were independently verified against their subjects, repository, workflow, source commit `0fb4bda416ec028212cf7f81e9d1fc2e381c150b` and GitHub-hosted runner identity on 2026-12-17. The extracted manifest matched the signed bytes and the OCI SBOM matched the signed predicate. The signed predicate is `https://spdx.dev/Document/v2.3`, unlike the unversioned BuildKit predicate. The signing job is isolated from build and scanner jobs and requests scoped OIDC and attestation permissions; pull-request runs skip signing. These attestations do not publish or attach signatures to a registry image. An eventual registry release requires separately authorized publication and verification of the published image and its signatures. Do not place secrets in build arguments: maximum-mode provenance can record them.

The later [CI run 50081826155](https://github.com/TituJesh/PathDoc/actions/runs/50081826155) passed for commit `d6978a1df15c751b1680ab466407c459785673a9`. Its four signed OCI archive and image-manifest bundles were independently verified against that commit and workflow. Scout's SBOM and provenance presence policy passed for the same OCI image in a temporary local registry; the copyleft policy did not pass. These signatures were not tested as attachments on Docker Hub. New release commits and a published registry image require their own checks.

On 2026-12-18, a new arm64 image built under emulation from the candidate Dockerfile passed the isolated runtime/TLS checks and matched the bundled inventory and upstream notice archive. Trivy reported no high or critical findings using the previously cached database. Its package identities matched the arm64 image used for the independent source-companion checks in the [license review](LICENSE_REVIEW.md). This local image was built without provenance and is not evidence of a signed, published multi-platform image.

Later on 2026-12-18, Scout reported the previous base stale. A newer pinned builder and runtime were evaluated on amd64 and arm64. Both evaluation images passed high/critical Trivy scanning after the vulnerability database was refreshed. Five glibc and OpenSSL package records changed and their source companions were checked for both architectures; see the [license review](LICENSE_REVIEW.md). The final rebuilt image still needs its own registry and signature checks.

The guarded Docker Hub staging workflow builds and checks a multi-platform archive, requires an unused tag in a private repository, and attempts to attach and verify signed provenance and per-platform SBOMs. The workflow and registry signature verification have not yet run. Making the image public remains contingent on completing the package-specific source and notice review, publishing recipient-accessible source, and checking the exact staged image and its signatures. PyPI publication is separately gated on publicly retrievable source bundles with the expected hashes.

Later on 2026-12-18, the supplier's public package-index signing keys were retrieved using the HTTPS `apk-configuration` key-discovery endpoint. All three RSA/SHA-256 signatures on each downloaded architecture index verified with the published keys. All 35 installed package names, versions and control checksums matched the corresponding signed index. The binary control checksum uses SHA-1; package data and the companion source-manifest entries were separately checked with SHA-256. The 22 source companions for each architecture were not separately listed in those indexes, and their checks are not independent source-package signature verification. The two index archive SHA-256 values were `b013d7f11d481cec81d704115a4a621ccf5c3f7f5a44b4d3c067de379a9ecae6` (amd64) and `e0952596c8709f7e27a7d5dc4e8fd5176c99c7c1bf4d02380c03648b6b0867c7` (arm64). The indexes and key material were retained as local evidence.

After expanding the notice archive on 2026-12-18, the locally rebuilt two-platform OCI archive passed SBOM/provenance linkage validation and both platforms passed runtime, TLS, inventory and bundled-notice checks; arm64 ran under emulation. Platform-specific image archives were scanned with Trivy's refreshed database, which reported no high or critical findings for either architecture. The local BuildKit attestations are unsigned and are not a Docker Hub signature check.
