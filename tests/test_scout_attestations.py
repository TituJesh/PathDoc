import io
import tarfile

import pytest

from scripts.check_scout_attestations import check_scout_output, extract_oci
from scripts.check_scout_registry import check_policy
from test_oci_attestations import make_archive


def test_extracts_checked_oci_layout(tmp_path):
    source = tmp_path / "image.tar"
    make_archive(source)
    target = tmp_path / "layout"
    target.mkdir()
    extract_oci(source, target)
    assert (target / "index.json").is_file()
    assert (target / "oci-layout").is_file()


@pytest.mark.parametrize("name", ["../escape", "blobs/sha256/not-a-digest"])
def test_rejects_unexpected_archive_paths(tmp_path, name):
    source = tmp_path / "bad.tar"
    with tarfile.open(source, "w") as archive:
        item = tarfile.TarInfo(name)
        item.size = 1
        archive.addfile(item, io.BytesIO(b"x"))
    with pytest.raises(ValueError):
        extract_oci(source, tmp_path / "layout")


def test_requires_both_scout_attestations_and_correct_image():
    digest = "sha256:" + "a" * 64
    good = "SBOM obtained from attestation\nProvenance obtained from attestation\ndigest: aaaaaaaaaaaa"
    check_scout_output(good, digest)
    with pytest.raises(ValueError):
        check_scout_output(good.replace("Provenance obtained from attestation", ""), digest)
    with pytest.raises(ValueError):
        check_scout_output(good, "sha256:" + "b" * 64)


def test_registry_check_fails_closed_and_reports_other_policy_failures():
    required = ["https://slsa.dev/provenance/v1", "https://spdx.dev/Document"]
    results = {"supply-chain-attestations": {"pass": True, "bindings": {"required_attestations": required}},
               "copyleft-license": {"pass": False}, "default-non-root-user": {"pass": True}}
    assert check_policy(results) == ["copyleft-license"]
    results["supply-chain-attestations"]["bindings"]["required_attestations"] = required[:1]
    with pytest.raises(ValueError, match="SBOM and provenance"):
        check_policy(results)
    with pytest.raises(ValueError, match="SBOM and provenance"):
        check_policy({})
