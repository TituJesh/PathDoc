"""Verify a multi-platform OCI archive and export signing inputs."""

import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path

try:
    from .check_release_index import validate_index
    from .verify_oci_attestations import verify_archive
except ImportError:
    from check_release_index import validate_index
    from verify_oci_attestations import verify_archive


def prepare(archive_path, output_dir):
    findings = verify_archive(archive_path)
    with tarfile.open(archive_path, "r") as archive:
        root = json.load(archive.extractfile("index.json"))
        descriptors = root.get("manifests", [])
        if len(descriptors) != 1:
            raise ValueError("Expected one top-level OCI index")
        descriptor = descriptors[0]
        digest = descriptor.get("digest", "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError("Invalid top-level OCI index digest")
        member = archive.getmember("blobs/sha256/" + digest[7:])
        if not member.isfile() or member.size > 80 * 1024 * 1024:
            raise ValueError("Invalid OCI index blob")
        raw = archive.extractfile(member).read()
        if len(raw) != descriptor.get("size") or hashlib.sha256(raw).hexdigest() != digest[7:]:
            raise ValueError("OCI index digest mismatch")
        platforms = validate_index(json.loads(raw))
    if set(platforms.values()) != {d for d, _ in findings}:
        raise ValueError("Verified attestations do not match the release platforms")
    output_dir.mkdir(parents=True, exist_ok=True)
    for platform, platform_digest in platforms.items():
        sbom = findings[(platform_digest, "https://spdx.dev/Document")]["predicate"]
        (output_dir / f"{platform.split('/')[1]}.spdx.json").write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    metadata = {"index_digest": digest, "platforms": platforms}
    (output_dir / "release-metadata.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = prepare(args.archive, args.output)
    print("Verified multi-platform OCI archive; signatures are still required:", json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
