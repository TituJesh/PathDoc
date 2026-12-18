"""Collect recognizable notice files from reviewed upstream source archives.

This is a best-effort aid to review. It does not find every copyright notice or
prove that all applicable distribution requirements have been satisfied.
"""

import argparse
import hashlib
import json
import re
import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

try:
    from .verify_source_bundle import verify
except ImportError:
    from verify_source_bundle import verify


NOTICE_NAME = re.compile(r"^(?:license|licence|copying|copyright|notice|authors)(?:$|[._-])", re.I)
MAX_FILE = 4 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_FILES = 10000


def safe_name(name):
    while name.startswith("./"):
        name = name[2:]
    path = PurePosixPath(name)
    if not name or name.startswith("/") or "\\" in name or ":" in name or any(p in (".", "..") for p in path.parts):
        raise ValueError(f"Unsafe source archive path: {name}")
    return path.as_posix()


def extract(bundle: Path, inventory: Path, notices: Path, output: Path):
    verify(bundle, inventory, notices)
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    records = []
    archive_counts = {}
    written = set()
    total = 0
    created = False
    try:
        with output.open("xb") as file:
            created = True
            with zipfile.ZipFile(file, "w", compression=zipfile.ZIP_DEFLATED) as result:
                def add(item, original, size, read):
                    nonlocal total
                    basename = PurePosixPath(original).name
                    certificate_source = basename == "certdata.txt" and "ca-certificates-bundle" in item["packages"]
                    parts = PurePosixPath(original).parts
                    uuid_source = ("libuuid" in item["packages"] and parts[-3:-1] == ("libuuid", "src")
                                   and basename.endswith((".c", ".h")))
                    if not NOTICE_NAME.match(basename) and not certificate_source and not uuid_source:
                        return
                    name = safe_name(original)
                    if size > MAX_FILE or total + size > MAX_TOTAL or len(records) >= MAX_FILES:
                        raise ValueError("Source notice extraction limit exceeded")
                    target = item["file"] + "/" + name
                    if target in written:
                        raise ValueError(f"Duplicate notice path: {target}")
                    data = read()
                    if len(data) != size:
                        raise ValueError(f"Incomplete source notice: {name}")
                    result.writestr(target, data)
                    written.add(target)
                    total += size
                    records.append({"archive": item["file"], "packages": item["packages"],
                                    "source_path": name, "file": target,
                                    "sha256": hashlib.sha256(data).hexdigest()})

                for item in manifest["files"]:
                    source_path = bundle / item["file"]
                    before = len(records)
                    if source_path.name.endswith(".zip"):
                        with zipfile.ZipFile(source_path) as source:
                            for member in source.infolist():
                                if not member.is_dir() and not stat.S_ISLNK(member.external_attr >> 16):
                                    add(item, member.filename, member.file_size, lambda m=member: source.read(m))
                    else:
                        with tarfile.open(source_path, "r|gz") as source:
                            for member in source:
                                if member.isfile():
                                    add(item, member.name, member.size, lambda m=member: source.extractfile(m).read())
                    archive_counts[item["file"]] = len(records) - before
                result.writestr("manifest.json", json.dumps({
                    "limitations": "Filename-based selection is incomplete; review copyright, source and license obligations separately.",
                    "archive_notice_counts": archive_counts,
                    "files": records,
                }, indent=2) + "\n")
    except BaseException:
        if created:
            output.unlink(missing_ok=True)
        raise
    return len(records), sum(count == 0 for count in archive_counts.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("image_notices", type=Path)
    parser.add_argument("output", type=Path, help="new ZIP file")
    args = parser.parse_args()
    count, missing = extract(args.bundle, args.inventory, args.image_notices, args.output)
    print(f"Collected {count} possible upstream notice files; {missing} archives had no filename match. Review remains required.")


if __name__ == "__main__":
    main()
