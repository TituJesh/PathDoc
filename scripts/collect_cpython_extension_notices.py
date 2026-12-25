"""Collect notice-bearing files from a reviewed CPython source companion."""

import argparse
import gzip
import hashlib
import io
import json
import re
import tarfile
import zipfile
from pathlib import Path, PurePosixPath


SOURCE_REVISION = "39507d158adb08071de52264b78afc47457c51b7"  # pragma: allowlist secret
NOTICE = re.compile(rb"copyright|spdx-license|redistribution|permission is hereby granted|licensed under|all rights reserved", re.I)


def collect(companion: Path, output: Path) -> int:
    with gzip.open(companion, "rb") as source, tarfile.open(fileobj=source, mode="r|", ignore_zeros=True) as apk:
        candidates = [m for m in apk if m.isfile() and m.name.endswith(f"git:{SOURCE_REVISION}.tar.gz")]
        # Streamed archives cannot revisit members. Reopen once the unique path is known.
    if len(candidates) != 1:
        raise ValueError("Expected exactly one reviewed CPython upstream archive")
    with gzip.open(companion, "rb") as source, tarfile.open(fileobj=source, mode="r|", ignore_zeros=True) as apk:
        member = next(m for m in apk if m.name == candidates[0].name)
        upstream = apk.extractfile(member).read()
    selected = {}
    prefix = f"cpython-{SOURCE_REVISION}/"
    directories = {"Include", "Modules", "Objects", "Parser", "Programs", "Python"}
    with tarfile.open(fileobj=io.BytesIO(upstream), mode="r:gz") as source:
        for member in source:
            if not member.isfile() or not member.name.startswith(prefix) or member.size > 2_000_000:
                continue
            relative = member.name[len(prefix):]
            path = PurePosixPath(relative)
            if path.is_absolute() or ".." in path.parts or "\\" in relative or path.as_posix() != relative:
                raise ValueError(f"Invalid source path: {relative}")
            if not path.parts or path.parts[0] not in directories:
                continue
            if path.suffix not in (".c", ".h", ".inc", ".rst", ".txt"):
                continue
            data = source.extractfile(member).read()
            if NOTICE.search(data):
                if relative in selected:
                    raise ValueError(f"Duplicate source path: {relative}")
                selected[relative] = data
    if "Modules/_cursesmodule.c" not in selected or b"Oliver Andrich" not in selected["Modules/_cursesmodule.c"]:
        raise ValueError("Expected CPython curses notice is absent")
    if "Objects/mimalloc/alloc-override.c" not in selected or b"Copyright (c) 2018-2026, Microsoft Research, Daan Leijen" not in selected["Objects/mimalloc/alloc-override.c"]:
        raise ValueError("Expected CPython mimalloc attribution is absent")
    manifest = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(selected.items())}
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(selected.items()):
            info = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
        info = zipfile.ZipInfo("manifest.json", (1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return len(selected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("companion", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError("Output already exists")
    print(f"Collected {collect(args.companion, args.output)} marker-selected files; review remains required.")


if __name__ == "__main__":
    main()
