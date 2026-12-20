"""Collect notice-bearing CPython standard-library files for distribution."""

import argparse
import hashlib
import json
import re
import zipfile
from pathlib import Path, PurePosixPath


NOTICE = re.compile(rb"copyright|spdx-license-identifier|licensed under|permission is hereby granted|redistribution and use", re.I)


def collect(files, output):
    for name in files:
        path = PurePosixPath(name)
        if path.is_absolute() or "\\" in name or ".." in path.parts or path.as_posix() != name:
            raise ValueError(f"Invalid standard-library path: {name}")
    selected = {name: data for name, data in files.items() if NOTICE.search(data)}
    if not selected or "optparse.py" not in selected:
        raise ValueError("Expected CPython notice-bearing modules are missing")
    manifest = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(selected.items())}
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(selected.items()):
            info = zipfile.ZipInfo("stdlib/" + name, (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, data)
        info = zipfile.ZipInfo("manifest.json", (1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return len(selected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stdlib", type=Path, help="matching installed CPython standard-library directory")
    parser.add_argument("output", type=Path, help="new notice ZIP")
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError("Output already exists")
    files = {p.relative_to(args.stdlib).as_posix(): p.read_bytes()
             for p in args.stdlib.rglob("*.py") if p.is_file() and not p.is_symlink()}
    print(f"Collected {collect(files, args.output)} notice-bearing files; review remains required.")


if __name__ == "__main__":
    main()
