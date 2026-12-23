# Modifying the container's glibc

The PathDoc release-candidate image includes glibc under LGPL-2.1-or-later.
The corresponding source companion, build recipe and patches are in the
architecture-specific source bundle linked from the image's
`/app/third-party/NOTICE.md` and the [Docker Hub overview](https://hub.docker.com/r/titujesh/pathdoc).
The bundles are available once the corresponding release is published.

## Extract the source companion

Use Linux, or WSL on Windows, with Python 3.12 or newer. Some filenames in the
companion contain colons and cannot be extracted onto a native Windows
filesystem. Download the source ZIP for your image architecture and extract it
to a new directory. From that directory, unpack the glibc companion:

```sh
python3 -c "import sys,tarfile; t=tarfile.open(sys.argv[1], 'r:gz', ignore_zeros=True); t.extractall(sys.argv[2], filter='data')" \
  sources/glibc-2.44-source-2.44-r39.apk glibc-source
cd glibc-source/usr/src/glibc-2.44
sha256sum -c SOURCES.sha256
```

The `upstream/` directory contains the matching upstream source archive and
its identity records. The companion also contains the build recipe and patches;
the resolved recipe is in `.melange.yaml` at the root of the unpacked APK.
Some build steps fetch inputs over the network. The commands above do not
compile a replacement library by themselves.

## Try a compatible replacement

On a Linux Docker host, a recipient can test a compatible `libc.so.6` for the
same architecture by bind-mounting it over the image's library. Substitute the
actual path, image reference and architecture:

```sh
docker run --rm --network none --platform linux/amd64 \
  --mount "type=bind,src=/absolute/path/to/libc.so.6,dst=/usr/lib/libc.so.6,readonly" \
  titujesh/pathdoc:0.1.0rc1 --help
```

On 2026-12-23, the `2.44-r39` amd64 source companion and its patches were used
to build a library with a modified nonfunctional banner in an isolated Linux
builder. The rebuilt library printed the changed banner when mounted into the
refreshed candidate image, and its CLI and isolated DNS, TCP, HTTPS and
TLS-validation checks passed. For emulated arm64, the test used a binary copy
modified in its banner; an arm64 source rebuild was not performed. These checks
do not prove
that every compatible change will work. Do not use an untrusted replacement
library. See the
[license review](LICENSE_REVIEW.md) for the source and notice evidence and its
remaining limitations.
