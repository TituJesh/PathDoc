import hashlib
import io
import json
import subprocess
import sys
import tarfile

import pytest

from scripts.verify_oci_attestations import EXPECTED, verify_archive


def make_archive(path, *, missing=False, corrupt=False, wrong_target=False,
                 wrong_subject=False, missing_subject=False, wrong_statement_type=False):
    blobs = {}

    def descriptor(content):
        raw = json.dumps(content, separators=(",", ":")).encode()
        digest = hashlib.sha256(raw).hexdigest()
        blobs[digest] = raw
        return {"digest": "sha256:" + digest, "size": len(raw)}

    image = descriptor({"schemaVersion": 2, "config": {}, "layers": []})
    image["platform"] = {"os": "linux", "architecture": "amd64"}
    kinds = list(EXPECTED)
    if missing:
        kinds.pop()
    layers = []
    for kind in kinds:
        predicate = {"spdxVersion": "SPDX-2.3", "packages": [{"name": "example"}]} if kind.endswith("Document") else {"buildDefinition": {}, "runDetails": {}}
        statement = {
            "_type": "invalid" if wrong_statement_type else "https://in-toto.io/Statement/v1",
            "predicateType": kind,
            "predicate": predicate,
        }
        if not missing_subject:
            statement["subject"] = [{"name": "example", "digest": {
                "sha256": "0" * 64 if wrong_subject else image["digest"][7:],
            }}]
        item = descriptor(statement)
        item.update({"mediaType": "application/vnd.in-toto+json", "annotations": {"in-toto.io/predicate-type": kind}})
        layers.append(item)
    if corrupt:
        blobs[layers[0]["digest"][7:]] += b" "
    attestation = descriptor({"layers": layers})
    attestation["annotations"] = {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": "sha256:" + "0" * 64 if wrong_target else image["digest"]}
    index = descriptor({"manifests": [image, attestation]})
    with tarfile.open(path, "w") as archive:
        def add(name, raw):
            info = tarfile.TarInfo(name)
            info.size = len(raw)
            archive.addfile(info, io.BytesIO(raw))
        add("index.json", json.dumps({"manifests": [index]}).encode())
        add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        for digest, data in blobs.items():
            add("blobs/sha256/" + digest, data)


def test_verified_archive_contains_both_attestations(tmp_path):
    path = tmp_path / "image.tar"
    make_archive(path)
    assert len(verify_archive(path)) == 2


def test_cli_exports_the_spdx_predicate_for_signing(tmp_path):
    path = tmp_path / "image.tar"
    make_archive(path)
    output = tmp_path / "evidence"
    subprocess.run([sys.executable, "scripts/verify_oci_attestations.py", str(path), "--output-dir", str(output)], check=True)
    assert json.loads((output / "image.spdx.json").read_text(encoding="utf-8"))["spdxVersion"] == "SPDX-2.3"
    digest = next(iter(verify_archive(path)))[0]
    assert hashlib.sha256((output / "image.manifest.json").read_bytes()).hexdigest() == digest[7:]


@pytest.mark.parametrize("change", ["missing", "corrupt", "wrong_target", "wrong_subject", "missing_subject", "wrong_statement_type"])
def test_rejects_missing_corrupt_or_unlinked_attestation(tmp_path, change):
    path = tmp_path / "image.tar"
    make_archive(path, **{change: True})
    with pytest.raises(ValueError):
        verify_archive(path)
