"""Check that Docker Scout reads both attestations from a local OCI archive.

This verifies image/statement linkage and blob hashes, not signatures or
publisher identity. The archive is unpacked into an isolated temporary layout.
"""

import argparse
import hashlib
import os
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

try:
    from .verify_oci_attestations import verify_archive
except ImportError:
    from verify_oci_attestations import verify_archive


MAX_UNPACKED = 2 * 1024 * 1024 * 1024
MARKERS = (
    "SBOM obtained from attestation",
    "Provenance obtained from attestation",
)


def extract_oci(archive_path: Path, output: Path):
    """Copy only OCI files and reject links, duplicates and incorrect blobs."""
    seen = set()
    total = 0
    with tarfile.open(archive_path, "r") as archive:
        for member in archive:
            name = member.name
            if member.isdir() and name in ("blobs", "blobs/sha256"):
                continue
            blob = re.fullmatch(r"blobs/sha256/([0-9a-f]{64})", name)
            if not member.isfile() or not (name in ("index.json", "oci-layout") or blob):
                raise ValueError(f"Unexpected OCI archive member: {name}")
            if name in seen:
                raise ValueError(f"Duplicate OCI archive member: {name}")
            seen.add(name)
            total += member.size
            if total > MAX_UNPACKED:
                raise ValueError("OCI archive exceeds the unpacked size limit")
            destination = output.joinpath(*name.split("/"))
            destination.parent.mkdir(parents=True, exist_ok=True)
            digest = hashlib.sha256()
            with archive.extractfile(member) as source, destination.open("wb") as target:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
                    target.write(chunk)
            if blob and digest.hexdigest() != blob.group(1):
                raise ValueError(f"OCI blob digest mismatch: {name}")
    if not {"index.json", "oci-layout"} <= seen:
        raise ValueError("OCI layout metadata is missing")


def check_scout_output(output: str, image_digest: str):
    for marker in MARKERS:
        if not any(marker in line for line in output.splitlines()):
            raise ValueError(f"Scout did not report: {marker}")
    if image_digest[7:19] not in output:
        raise ValueError("Scout output does not identify the verified image digest")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    findings = verify_archive(args.archive)
    digests = {digest for digest, _ in findings}
    if len(digests) != 1:
        raise ValueError("Scout check supports a single image platform")
    digest = next(iter(digests))
    with tempfile.TemporaryDirectory(prefix="pathdoc-scout-") as temporary:
        root = Path(temporary)
        layout, cache = root / "layout", root / "cache"
        layout.mkdir()
        extract_oci(args.archive, layout)
        env = os.environ.copy()
        env["DOCKER_SCOUT_CACHE_DIR"] = str(cache)
        command = ["docker", "scout", "quickview", "oci-dir://" + layout.as_posix()]
        try:
            result = subprocess.run(command, text=True, encoding="utf-8", errors="replace",
                                    capture_output=True, env=env, timeout=180, check=False)
        except FileNotFoundError as exc:
            raise RuntimeError("Docker and the Docker Scout CLI are required") from exc
        combined = result.stdout + "\n" + result.stderr
        if result.returncode:
            raise RuntimeError(f"Docker Scout exited with {result.returncode}:\n{combined}")
        check_scout_output(combined, digest)
        print(f"Scout read SBOM and provenance for image {digest}; signatures were not verified.")


if __name__ == "__main__":
    main()
