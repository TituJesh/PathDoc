# Common license texts

Except for the GCC runtime exception described below, the files in `common/` reproduce the corresponding standard texts from Debian's `common-licenses` directory in the previously pinned `python:3.15-slim-trixie` builder image, digest `sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d`. One trailing space was removed from the MPL text. They are included in the runtime image as a convenience for reviewing the licenses recorded in its package inventory.

The exception is `common/GCC-exception-3.1`, copied verbatim from `COPYING.RUNTIME` in the GCC source archive referenced by the image's `libgcc` SBOM, at commit `78d4ac73dd391005b895a6148cd9831e28e1208b`.

These general texts are not a substitute for package-specific copyright notices, corresponding source, license exceptions, or an assessment of distribution obligations. See [the image security review](../docs/IMAGE_SECURITY.md).
