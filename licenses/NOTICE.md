# Common license texts

The image contains PathDoc's MIT license at `/app/LICENSE`, Python distribution metadata and any bundled dependency license files under `/app/dependencies/`, and the operating-system package SPDX documents under `/var/lib/db/sbom/`. The technical package inventory and recorded source links are at `/app/third-party/runtime-inventory.json`. The inventory is a review aid, not a guarantee that every source, patch, copyright notice or license obligation is included.

`/app/third-party/upstream-notices.zip` contains 187 selected upstream license, copyright and notice files, plus a manifest identifying their source archives and paths. They were collected from the recorded upstream sources for the pinned image and Python dependencies. Alongside filename matches, the collection includes certificate data and libuuid source files whose headers contain copyright notices. It can include files for components not shipped, or miss notices in other files; it is additional evidence, not a determination that every required notice is present. The source archives and corresponding-source distribution are separate.

For a published `0.1.0rc1` image, the release process must make the reviewed source and notices available alongside the release at these architecture-specific locations:

- [Linux amd64 source bundle](https://github.com/TituJesh/PathDoc/releases/download/v0.1.0rc1/pathdoc-0.1.0rc1-sources-amd64.zip)
- [Linux arm64 source bundle](https://github.com/TituJesh/PathDoc/releases/download/v0.1.0rc1/pathdoc-0.1.0rc1-sources-arm64.zip)

The links are not evidence that a release exists. Before distributing an image, the maintainer must complete the source and notice review, publish the applicable bundles, and verify that recipients can access them.

The standard license texts in `common/` reproduce the corresponding texts from Debian's `common-licenses` directory in the previously pinned `python:3.15-slim-trixie` builder image, digest `sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d`. One trailing space was removed from the MPL text. Other files in that directory provide component-specific notices and additional license texts as described below.

The exception is `common/GCC-exception-3.1`, copied verbatim from `COPYING.RUNTIME` in the GCC source archive referenced by the image's `libgcc` SBOM, at commit `78d4ac73dd391005b895a6148cd9831e28e1208b`.

`common/tomllib-MIT` contains the [upstream tomli MIT notice](https://github.com/hukkin/tomli/blob/master/LICENSE) for the MIT-licensed `tomllib` code shipped in the Python standard library.

`common/cpython-optparse-BSD-3-Clause` reproduces the copyright notice, conditions, and disclaimer from the installed CPython standard library's `optparse.py`. The image test compares it with that file's `__copyright__` text.

`common/cpython-stdlib-notices.zip` contains the complete installed Python standard-library source files in which a copyright or licensing marker was found, including the `_pyrepl` supporting-documentation notices. Its manifest records SHA-256 digests, and the image test checks the selection and bytes against the installed files. This marker-based collection can still miss notices without those markers.

`common/pydantic-core-rust-notices.zip` contains license, copyright, notice and author files found in the registry crate archives listed by the `pydantic-core` 2.50.5 source distribution's `Cargo.lock`, together with crate metadata and a checksum manifest. All 101 crate archive checksums matched that lockfile. Two archives did not contain a file with a license, copyright or notice filename: the `r-efi` AUTHORS file contains its license terms, and the archive includes the MIT, Apache-2.0 and Apache-2.0-with-LLVM-exception license files from the exact `wit-bindgen` revision identified by its crate's `.cargo_vcs_info.json`. The installed extension matches the hash-locked PyPI wheel for each architecture. The source distribution's lockfile does not establish which crates were linked into those wheels, and this collection alone does not establish that every applicable notice has been identified.

`common/GFDL-1.3` is the [GNU Free Documentation License version 1.3](https://www.gnu.org/licenses/fdl-1.3.txt). The included Readline and History manuals state that they are licensed under version 1.3 or later, with no invariant sections or cover texts. Their editable Texinfo sources are in the Readline source companion in the corresponding source bundle.

`common/netbase-copyright` reproduces the copyright notice from [Debian netbase 6.5](https://sources.debian.org/copyright/license/netbase/6.5/). The image's `/etc/services` and `/etc/protocols` closely resemble files in that package; their exact history has not been established. The corresponding Wolfi source companion contains the actual image files, and the source bundle includes the Debian 6.5 snapshot for comparison. The GPL-2 text is in `common/GPL-2`.

The image's `/etc/profile` traces through Wolfi's [original profile](https://github.com/wolfi-dev/os/blob/8b00124086c1/wolfi-baselayout/vendor/etc/profile), which closely resembles the [Alpine profile](https://github.com/alpinelinux/aports/blob/6ca85435cec287fd3b0944afd0083dfd73ea5f89/main/alpine-baselayout/profile) from before Wolfi introduced the file. The matching Alpine [package recipe](https://github.com/alpinelinux/aports/blob/6ca85435cec287fd3b0944afd0083dfd73ea5f89/main/alpine-baselayout/APKBUILD) declares GPL-2.0-only. The exact Wolfi source companion and those historical comparison files are included in the source bundle; the GPL-2 text is in `common/GPL-2`. The profile credits an Arch Linux source for part of the file.

The refreshed runtime includes four post-quantum-cryptography metapackages whose installed contents are SPDX metadata. Three declare `NIST-PD`; the [SPDX NIST notice](https://spdx.org/licenses/NIST-PD.html) provides its reference text. `PQC-RFC-10024` declares `LicenseRef-scancode-ietf`; the package's SPDX extracted text is a placeholder. See the [ScanCode identifier](https://scancode-licensedb.aboutcode.org/ietf.html) and [RFC 10024's own copyright and terms](https://www.rfc-editor.org/rfc/rfc10024.html). These references do not determine which terms apply to the distributed metadata or resolve its notice obligations.

These general texts are not a substitute for package-specific copyright notices, corresponding source, license exceptions, or an assessment of distribution obligations. See the [image security review](https://github.com/TituJesh/PathDoc/blob/phase6-ci-review/docs/IMAGE_SECURITY.md) and [license review](https://github.com/TituJesh/PathDoc/blob/phase6-ci-review/docs/LICENSE_REVIEW.md).
