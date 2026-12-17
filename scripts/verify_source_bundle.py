"""Verify collected source files and their reviewed image-license inventory.

This detects missing or changed files; it does not establish that the source,
patches, notices or license obligations are complete.
"""

import argparse
import hashlib
import json
import re
import zipfile
from collections import defaultdict
from pathlib import Path

try:
    from .check_image_licenses import inventory as read_inventory
    from .collect_image_sources import inventory_sha256, pypi_source
except ImportError:
    from check_image_licenses import inventory as read_inventory
    from collect_image_sources import inventory_sha256, pypi_source


def file_sha256(path: Path):
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def image_source_checksums(notices: Path):
    """Find explicit SHA-256 checksums on source packages linked to installed APKs."""
    checksums = {}
    with zipfile.ZipFile(notices) as archive:
        for name in archive.namelist():
            if not name.startswith("var/lib/db/sbom/") or not name.endswith(".spdx.json"):
                continue
            document = json.loads(archive.read(name))
            applications = {p.get("SPDXID") for p in document.get("packages", []) if p.get("primaryPackagePurpose") == "APPLICATION" and p.get("SPDXID", "").startswith("SPDXRef-Package-apk-")}
            source_ids = {r.get("relatedSpdxElement") for r in document.get("relationships", []) if r.get("spdxElementId") in applications and r.get("relationshipType") == "GENERATED_FROM"}
            for package in document.get("packages", []):
                url = package.get("downloadLocation")
                if package.get("SPDXID") not in source_ids or package.get("primaryPackagePurpose") != "SOURCE" or not isinstance(url, str) or not url.startswith("https://"):
                    continue
                for checksum in package.get("checksums", []):
                    if checksum.get("algorithm") != "SHA256":
                        continue
                    value = checksum.get("checksumValue", "").lower()
                    if not re.fullmatch(r"[0-9a-f]{64}", value) or (url in checksums and checksums[url] != value):
                        raise ValueError("Invalid or conflicting source checksum in image metadata")
                    checksums[url] = value
    return checksums


def verify(bundle: Path, inventory_file: Path, notices: Path, *, verify_pypi=False):
    expected = json.loads(inventory_file.read_text(encoding="utf-8"))["packages"]
    if read_inventory(notices) != expected:
        raise ValueError("Image notice metadata differs from the reviewed inventory")
    image_checksums = image_source_checksums(notices)
    manifest_path = bundle / "manifest.json"
    if manifest_path.is_symlink():
        raise ValueError("Source manifest must be a regular file")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("inventory_digest_format") != "canonical-json-v1" or manifest.get("inventory_sha256") != inventory_sha256(inventory_file):
        raise ValueError("Source manifest names a different inventory")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("Source manifest has no files")
    names = set()
    expected_wolfi = defaultdict(set)
    for name, data in expected["wolfi"].items():
        for url in data["sources"]:
            expected_wolfi[url].add(name)
    seen_wolfi, seen_python = set(), set()
    for item in files:
        name = item.get("file", "")
        if not re.fullmatch(r"(?:wolfi|python)-[0-9a-f]{20}\.(?:tar\.gz|zip)", name) or name in names:
            raise ValueError("Invalid or duplicate source filename")
        names.add(name)
        expected_hash = item.get("sha256", "")
        if not re.fullmatch(r"[0-9a-f]{64}", expected_hash):
            raise ValueError("Invalid source SHA-256")
        path = bundle / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Source archive is missing or is not a regular file: {name}")
        actual_hash, actual_size = file_sha256(path)
        if actual_hash != expected_hash or actual_size != item.get("size"):
            raise ValueError(f"Source archive changed: {name}")
        if item.get("ecosystem") == "python":
            packages = item.get("packages")
            if not isinstance(packages, list) or len(packages) != 1 or packages[0] not in expected["python"] or packages[0] in seen_python:
                raise ValueError("Python source mapping is invalid or duplicated")
            seen_python.add(packages[0])
            if item.get("expected_sha256") != actual_hash:
                raise ValueError(f"Python source does not match its recorded PyPI hash: {name}")
            if verify_pypi:
                url, current_hash = pypi_source(packages[0], expected["python"][packages[0]]["version"])
                if item.get("url") != url or current_hash != actual_hash:
                    raise ValueError(f"Python source does not match current PyPI metadata: {name}")
        elif item.get("ecosystem") == "wolfi":
            url = item.get("url")
            if url in seen_wolfi or url not in expected_wolfi or set(item.get("packages", [])) != expected_wolfi[url]:
                raise ValueError("Wolfi source mapping is invalid or duplicated")
            if url in image_checksums and actual_hash != image_checksums[url]:
                raise ValueError(f"Source archive does not match the image's SPDX checksum: {name}")
            seen_wolfi.add(url)
        else:
            raise ValueError("Unknown source ecosystem")
    if seen_wolfi != set(expected_wolfi) or seen_python != set(expected["python"]):
        raise ValueError("Source manifest does not cover the reviewed inventory")
    expected_files = names | {"manifest.json"}
    if {p.name for p in bundle.iterdir()} != expected_files:
        raise ValueError("Source bundle contains unexpected or missing entries")
    missing = sorted(name for name, data in expected["wolfi"].items() if not data["sources"])
    if sorted(manifest.get("missing_wolfi_source_urls", [])) != missing:
        raise ValueError("Source manifest does not match missing-source records")
    return len(files), missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("notices", type=Path)
    parser.add_argument("--verify-pypi", action="store_true", help="recheck each Python source URL and hash with PyPI")
    args = parser.parse_args()
    count, missing = verify(args.bundle, args.inventory, args.notices, verify_pypi=args.verify_pypi)
    print(f"Verified {count} source archive hashes and image license metadata; "
          f"{len(missing)} Wolfi packages have no source URL. Legal review remains required.")


if __name__ == "__main__":
    main()
