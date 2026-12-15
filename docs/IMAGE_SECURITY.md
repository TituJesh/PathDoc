# Container license and attestation review

This technical review concerns the pinned Linux amd64 candidate image. It is not a legal opinion or a guarantee that all redistribution obligations have been met. Rebuilds and new versions require renewed review.

## License and notice review

PathDoc's own code is MIT licensed. At the owner's direction, the project can use GPL, LGPL and MPL components with documented review and notices. This is a change from a strict no-copyleft policy: Docker Scout's default **No copyleft licenses** rule still reports 21 package/license matches across 13 package identifiers. We do not suppress those results or represent the image as copyleft-free.

The candidate's embedded SPDX metadata lists 31 Wolfi packages. The [versioned technical inventory](../licenses/runtime-inventory.json) also records 13 installed Python packages and available upstream source archive URLs. `scripts/check_image_licenses.py` compares exact package versions, declared licenses and source links with this inventory; changes require review. It checks metadata, not legal compliance or whether a source offer is sufficient.

The candidate includes 31 Wolfi package SPDX files, selected common GPL/LGPL/MPL, Apache and BSD license texts, available Python dependency notices, Python package metadata and PathDoc's own license. The [notice](../licenses/NOTICE.md) records the source of the common texts; they do not replace package-specific obligations. Important findings:

- `gdbm`, `readline` and `xz` have GPL identifiers in the embedded metadata; glibc uses LGPL, and the certificate bundle and `zlib` include MPL metadata. Some package records list multiple licenses for different source files.
- The `libgcc` and `libstdc++` metadata includes GPL-3.0-or-later with the GCC exception. Assess the actual binaries and applicable terms before distribution.
- `markdown-it-py` and `mdurl` do not provide a top-level `License-Expression` or `License` metadata field. Their package classifiers identify MIT, and the included license texts contain the MIT permission grant. The inventory preserves `NOASSERTION` rather than inferring an SPDX declaration.
- The `wolfi-baselayout` and `wolfi-openssl-cbom` SPDX records do not provide a source archive URL. Their exact `chainguard-dev/stereo` recipe references returned HTTP 404 without authentication on 2026-12-15. A [public Wolfi baselayout recipe](https://github.com/wolfi-dev/os/blob/main/wolfi-baselayout.yaml) exists, but its correspondence to the image's exact build is unverified. Confirm exact source availability, applicable copyright notices and any source-offer obligations before distributing an image. Other upstream source locations are recorded in the inventory where the embedded metadata provides them.

To collect the files actually present and compare the metadata:

```console
python scripts/export_image_licenses.py pathdoc:local image-licenses.zip
python scripts/check_image_licenses.py image-licenses.zip licenses/runtime-inventory.json
```

The inventory check is a change detector, not legal clearance. Review unresolved metadata and applicable terms before publication. See [Wolfi](https://github.com/wolfi-dev/os) and the [GNU license guidance](https://www.gnu.org/licenses/gpl-faq.html) for upstream information.

## Attestations

The image job exports an OCI archive with BuildKit SLSA v1 provenance and an SPDX SBOM, using pinned builder and SBOM generator images. It checks metadata blob digests and BuildKit's attestation-manifest reference to the image manifest, then runs real TLS checks on the image loaded from that archive.

The local OCI archive contained both statements and passed linkage and digest checks, but those local statements were unsigned. Docker Scout 1.26.0 reported both attestations missing when evaluating the loaded local image; that Scout policy has not passed. See Docker's [attestation storage](https://docs.docker.com/build/metadata/attestations/attestation-storage/) and [image-store limitations](https://docs.docker.com/build/metadata/attestations/).

The [GitHub Actions run](https://github.com/TituJesh/PathDoc/actions/runs/49548215917) generated GitHub/Sigstore-signed provenance and an SBOM attestation for its OCI archive, and its GitHub CLI verification steps passed. The signing job is isolated from build and scanner jobs and requests scoped OIDC and attestation permissions; pull-request runs skip signing. This attests the archive, not a registry image, and does not resolve the local Scout policy result. An eventual registry release requires separately authorized publication and verification of the published image and its signatures. Do not place secrets in build arguments: maximum-mode provenance can record them.
