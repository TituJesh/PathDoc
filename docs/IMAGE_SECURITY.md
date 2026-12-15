# Container license and attestation review

This document records the local review of the Linux amd64 image on 2026-12-15. It is not a legal opinion or an assertion that all redistribution obligations have been met. Rebuilds and new versions require a new review.

## Licenses

PathDoc's own code is MIT licensed. The container also includes Debian libraries and Python dependencies under their own licenses. Docker Scout's default **No copyleft licenses** policy reported 103 package/license combinations across 31 package identifiers, including GPL, LGPL and MPL identifiers. That policy remains failed: shipping notices does not change the licenses or make a no-copyleft policy pass.

The exported Scout SPDX document has 89 package entries, including source and binary entries; 38 have `NOASSERTION` as their declared license. Some declarations contain multiple license identifiers from package metadata, so an automated match does not establish which terms apply to every shipped file. Examples requiring review include Debian glibc and readline package metadata. The image retains `/usr/share/doc/*/copyright`, common license texts and available Python distribution notices.

To collect the notices actually present in the exact local image:

```console
python scripts/export_image_licenses.py pathdoc:local image-licenses.zip
```

The local run exported 79 files: 37 Debian copyright files, 15 Python distribution notice files, common license texts and PathDoc's license. The archive is an inventory of available notices, not proof that every obligation or source-offer requirement is satisfied. Before distributing an image, review the SPDX inventory, ambiguous entries, actual binary and file licenses, and applicable notice/source requirements. Consult the upstream [Distroless project](https://github.com/GoogleContainerTools/distroless) and [Debian package copyright guidance](https://www.debian.org/doc/debian-policy/ch-docs.html#copyright-information).

## Attestations

The image job is configured to export an OCI archive with BuildKit SLSA v1 provenance and an SPDX SBOM, using pinned builder and SBOM generator images. It verifies the metadata blob digests and the BuildKit attestation-manifest reference to the image manifest, then tests the image loaded from that archive. The archive, extracted statements and image license bundle are configured as temporary CI artifacts; no image is pushed to a registry.

The local OCI archive contained both statements and passed the linkage and digest check. The statements were **not signed**, and this check does not authenticate the builder or guarantee the build inputs. Docker Scout 1.26.0 still reported both attestations missing when evaluating the loaded local image; the local Scout policy has therefore not passed. Whether an eventual registry-published image retains and exposes attestations must be tested if the owner later authorizes publication. Docker describes [attestation storage](https://docs.docker.com/build/metadata/attestations/attestation-storage/) and [image-store limitations](https://docs.docker.com/build/metadata/attestations/).

The GitHub Actions job itself remains unrun until the proposed changes are approved, committed and pushed. Do not place secrets in build arguments: maximum-mode provenance can record them.
