import pytest

from scripts.check_release_index import validate_index


def descriptor(arch, digest):
    return {"digest": "sha256:" + digest * 64, "platform": {"os": "linux", "architecture": arch}}


def attestation(digest, subject):
    return {"digest": "sha256:" + digest * 64, "platform": {"os": "unknown", "architecture": "unknown"},
            "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                            "vnd.docker.reference.digest": "sha256:" + subject * 64}}


def test_requires_both_platforms_and_linked_attestations():
    entries = [descriptor("amd64", "a"), descriptor("arm64", "b"), attestation("c", "a"), attestation("d", "b")]
    assert validate_index({"schemaVersion": 2, "manifests": entries}) == {
        "linux/amd64": "sha256:" + "a" * 64, "linux/arm64": "sha256:" + "b" * 64}
    with pytest.raises(ValueError, match="both"):
        validate_index({"schemaVersion": 2, "manifests": entries[1:]})
    with pytest.raises(ValueError, match="linked attestation"):
        validate_index({"schemaVersion": 2, "manifests": entries[:-1]})
    with pytest.raises(ValueError, match="duplicate"):
        validate_index({"schemaVersion": 2, "manifests": [*entries, descriptor("amd64", "e")]})
    with pytest.raises(ValueError, match="duplicate"):
        validate_index({"schemaVersion": 2, "manifests": [entries[0], descriptor("arm64", "a"), *entries[2:]]})
    with pytest.raises(ValueError, match="Invalid manifest digest"):
        validate_index({"schemaVersion": 2, "manifests": [{**entries[0], "digest": "sha256:bad"}, *entries[1:]]})
