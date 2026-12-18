import hashlib
import io
import json
import tarfile

import pytest

from scripts.prepare_release_image import prepare


def make_multiarch(path, *, missing_arm_provenance=False):
    blobs = {}

    def descriptor(content):
        raw = json.dumps(content, separators=(",", ":")).encode()
        digest = hashlib.sha256(raw).hexdigest()
        blobs[digest] = raw
        return {"digest": "sha256:" + digest, "size": len(raw)}

    manifests = []
    for arch in ("amd64", "arm64"):
        image = descriptor({"schemaVersion": 2, "architecture": arch, "config": {}, "layers": []})
        image["platform"] = {"os": "linux", "architecture": arch}
        layers = []
        for kind in ("https://spdx.dev/Document", "https://slsa.dev/provenance/v1"):
            if arch == "arm64" and kind.endswith("/v1") and missing_arm_provenance:
                continue
            predicate = ({"spdxVersion": "SPDX-2.3", "packages": [{"name": arch}]}
                         if kind.endswith("Document") else {"buildDefinition": {}, "runDetails": {}})
            statement = {"_type": "https://in-toto.io/Statement/v1", "predicateType": kind,
                         "predicate": predicate, "subject": [{"digest": {"sha256": image["digest"][7:]}}]}
            layer = descriptor(statement)
            layer.update({"mediaType": "application/vnd.in-toto+json", "annotations": {"in-toto.io/predicate-type": kind}})
            layers.append(layer)
        attestation = descriptor({"layers": layers})
        attestation["annotations"] = {"vnd.docker.reference.type": "attestation-manifest",
                                      "vnd.docker.reference.digest": image["digest"]}
        manifests.extend((image, attestation))
    index = descriptor({"schemaVersion": 2, "manifests": manifests})
    with tarfile.open(path, "w") as archive:
        def add(name, data):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        add("index.json", json.dumps({"manifests": [index]}).encode())
        add("oci-layout", b'{"imageLayoutVersion":"1.0.0"}')
        for digest, data in blobs.items():
            add("blobs/sha256/" + digest, data)


def test_prepare_exports_verified_platform_sboms(tmp_path):
    archive = tmp_path / "image.tar"
    make_multiarch(archive)
    output = tmp_path / "output"
    result = prepare(archive, output)
    assert set(result["platforms"]) == {"linux/amd64", "linux/arm64"}
    assert json.loads((output / "amd64.spdx.json").read_text())["packages"][0]["name"] == "amd64"
    assert json.loads((output / "arm64.spdx.json").read_text())["packages"][0]["name"] == "arm64"
    assert json.loads((output / "release-metadata.json").read_text()) == result


def test_prepare_rejects_missing_platform_provenance(tmp_path):
    archive = tmp_path / "image.tar"
    make_multiarch(archive, missing_arm_provenance=True)
    with pytest.raises(ValueError, match="Missing"):
        prepare(archive, tmp_path / "output")
