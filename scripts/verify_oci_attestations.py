"""Check an OCI archive's BuildKit SBOM and provenance linkage and digests.

This checks the archive's internal consistency; it does not verify signatures
or establish that the builder or its inputs are trustworthy.
"""

import argparse
import hashlib
import json
import re
import tarfile
from pathlib import Path


EXPECTED = {
    "https://spdx.dev/Document": "image.spdx.intoto.json",
    "https://slsa.dev/provenance/v1": "provenance.intoto.json",
}


def verify_archive(path: Path):
    with tarfile.open(path, "r") as archive:
        def read_json(name, limit=80 * 1024 * 1024):
            member = archive.getmember(name)
            if not member.isfile() or member.size > limit:
                raise ValueError(f"Invalid or oversized OCI member: {name}")
            return json.load(archive.extractfile(member))

        def read_blob(descriptor):
            digest = descriptor.get("digest", "")
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                raise ValueError("Invalid OCI digest")
            name = "blobs/sha256/" + digest[7:]
            member = archive.getmember(name)
            if not member.isfile() or member.size > 80 * 1024 * 1024:
                raise ValueError("Invalid or oversized OCI metadata blob")
            raw = archive.extractfile(member).read()
            if hashlib.sha256(raw).hexdigest() != digest[7:] or len(raw) != descriptor.get("size"):
                raise ValueError(f"OCI blob digest or size mismatch: {digest}")
            return json.loads(raw)

        root = read_json("index.json")
        manifests = []
        for descriptor in root.get("manifests", []):
            content = read_blob(descriptor)
            manifests.extend(content.get("manifests", [descriptor]))
        image_digests = {
            item["digest"] for item in manifests
            if item.get("annotations", {}).get("vnd.docker.reference.type") != "attestation-manifest"
            and item.get("platform", {}).get("os") not in (None, "unknown")
        }
        if not image_digests:
            raise ValueError("OCI archive has no platform image manifest")
        for descriptor in manifests:
            if descriptor.get("digest") in image_digests:
                read_blob(descriptor)
        found = {}
        for descriptor in manifests:
            annotations = descriptor.get("annotations", {})
            if annotations.get("vnd.docker.reference.type") != "attestation-manifest":
                continue
            target = annotations.get("vnd.docker.reference.digest")
            if target not in image_digests:
                raise ValueError("Attestation manifest does not reference an image manifest")
            for layer in read_blob(descriptor).get("layers", []):
                if layer.get("mediaType") != "application/vnd.in-toto+json":
                    continue
                statement = read_blob(layer)
                kind = statement.get("predicateType")
                if kind not in EXPECTED:
                    continue
                if statement.get("_type") not in ("https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1"):
                    raise ValueError("Unsupported in-toto statement type")
                subjects = statement.get("subject")
                if not isinstance(subjects, list) or not any(
                    isinstance(subject, dict)
                    and isinstance(subject.get("digest"), dict)
                    and subject["digest"].get("sha256") == target[7:]
                    for subject in subjects
                ):
                    raise ValueError("Attestation subject does not match its image manifest")
                if layer.get("annotations", {}).get("in-toto.io/predicate-type") != kind:
                    raise ValueError("Attestation type metadata disagrees")
                predicate = statement.get("predicate", {})
                if kind == "https://spdx.dev/Document" and (not predicate.get("spdxVersion") or not predicate.get("packages")):
                    raise ValueError("SPDX attestation is missing package data")
                if kind == "https://slsa.dev/provenance/v1" and not {"buildDefinition", "runDetails"} <= predicate.keys():
                    raise ValueError("SLSA provenance is incomplete")
                if (target, kind) in found:
                    raise ValueError("Duplicate attestation type for one image")
                found[(target, kind)] = statement
        for digest in image_digests:
            for kind in EXPECTED:
                if (digest, kind) not in found:
                    raise ValueError(f"Missing {kind} for image {digest}")
        return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    findings = verify_archive(args.archive)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for (digest, kind), statement in findings.items():
        name = f"{digest[7:19]}-{EXPECTED[kind]}"
        (args.output_dir / name).write_text(json.dumps(statement, indent=2) + "\n", encoding="utf-8")
    # The CI image is single-platform. Export the SPDX predicate itself for
    # the separate signed SBOM attestation of the OCI archive.
    digests = {digest for digest, _ in findings}
    if len(digests) == 1:
        digest = next(iter(digests))
        sbom = findings[(digest, "https://spdx.dev/Document")]["predicate"]
        (args.output_dir / "image.spdx.json").write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
        # Preserve the exact bytes: their SHA-256 is the platform image digest.
        with tarfile.open(args.archive, "r") as archive:
            raw = archive.extractfile("blobs/sha256/" + digest[7:]).read(80 * 1024 * 1024 + 1)
        if len(raw) > 80 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != digest[7:]:
            raise ValueError("Image manifest digest mismatch during export")
        (args.output_dir / "image.manifest.json").write_bytes(raw)
    print(f"Verified SPDX SBOM and SLSA provenance linkage for {len(findings) // 2} image(s); signatures were not verified.")


if __name__ == "__main__":
    main()
