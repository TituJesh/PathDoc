"""Validate a two-platform release index and its attestation references."""

import argparse
import json
import re
from pathlib import Path

PLATFORMS = {"linux/amd64", "linux/arm64"}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def validate_index(index):
    if index.get("schemaVersion") != 2 or not isinstance(index.get("manifests"), list):
        raise ValueError("Invalid image index")
    platforms = {}
    references = []
    for entry in index["manifests"]:
        digest = entry.get("digest", "")
        if not DIGEST.fullmatch(digest):
            raise ValueError("Invalid manifest digest")
        annotations = entry.get("annotations") or {}
        if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
            reference = annotations.get("vnd.docker.reference.digest", "")
            if not DIGEST.fullmatch(reference):
                raise ValueError("Invalid attestation reference")
            references.append(reference)
            continue
        platform = entry.get("platform") or {}
        key = f"{platform.get('os', '')}/{platform.get('architecture', '')}"
        if key not in PLATFORMS or key in platforms or digest in platforms.values():
            raise ValueError(f"Unexpected or duplicate image platform: {key}")
        platforms[key] = digest
    if platforms.keys() != PLATFORMS:
        raise ValueError("Release index must contain both amd64 and arm64")
    if set(references) != set(platforms.values()) or len(references) != len(PLATFORMS):
        raise ValueError("Each release platform must have one linked attestation manifest")
    return platforms


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=Path)
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()
    platforms = validate_index(json.loads(args.index.read_text(encoding="utf-8")))
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as output:
            for platform, digest in sorted(platforms.items()):
                output.write(f"{platform.split('/')[1]}={digest}\n")
    print("Verified image index platforms and linked attestation manifests:", json.dumps(platforms, sort_keys=True))


if __name__ == "__main__":
    main()
