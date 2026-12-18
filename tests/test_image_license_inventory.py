import json
import subprocess
import sys
import zipfile

import pytest

from scripts.check_image_licenses import inventory


def make_notices(path, *, version="1.0"):
    document = {"packages": [
        {"SPDXID": "SPDXRef-Package-apk-example-1", "primaryPackagePurpose": "APPLICATION",
         "name": "example", "versionInfo": version, "licenseDeclared": "MIT"},
        {"SPDXID": "SPDXRef-Source", "primaryPackagePurpose": "SOURCE", "downloadLocation": "https://example.com/source.tar.gz"},
        {"SPDXID": "SPDXRef-Unrelated", "primaryPackagePurpose": "SOURCE", "downloadLocation": "https://example.com/unrelated.tar.gz"},
    ], "relationships": [{"spdxElementId": "SPDXRef-Package-apk-example-1",
                           "relationshipType": "GENERATED_FROM", "relatedSpdxElement": "SPDXRef-Source"}]}
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("var/lib/db/sbom/example.spdx.json", json.dumps(document))
        archive.writestr("app/dependencies/demo-1.dist-info/METADATA", "Name: demo\nVersion: 1\nLicense-Expression: MIT\n")


def test_license_inventory_accepts_matching_metadata(tmp_path):
    archive = tmp_path / "notices.zip"
    make_notices(archive)
    assert inventory(archive)["wolfi"]["example"]["sources"] == ["https://example.com/source.tar.gz"]
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"packages": inventory(archive)}), encoding="utf-8")
    result = subprocess.run([sys.executable, "scripts/check_image_licenses.py", str(archive), str(baseline)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_license_inventory_rejects_changed_version(tmp_path):
    archive = tmp_path / "notices.zip"
    make_notices(archive)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"packages": inventory(archive)}), encoding="utf-8")
    make_notices(archive, version="2.0")
    result = subprocess.run([sys.executable, "scripts/check_image_licenses.py", str(archive), str(baseline)],
                            capture_output=True, text=True)
    assert result.returncode != 0
    assert "example" in result.stderr


def test_license_inventory_rejects_missing_metadata(tmp_path):
    archive = tmp_path / "empty.zip"
    with zipfile.ZipFile(archive, "w"):
        pass
    with pytest.raises(ValueError, match="metadata are missing"):
        inventory(archive)


def test_required_bundled_inventory_matches_reviewed_baseline(tmp_path):
    archive = tmp_path / "notices.zip"
    make_notices(archive)
    baseline = tmp_path / "baseline.json"
    expected = {"packages": inventory(archive)}
    baseline.write_text(json.dumps(expected), encoding="utf-8")
    command = [sys.executable, "scripts/check_image_licenses.py", str(archive), str(baseline), "--require-bundled-inventory"]
    missing = subprocess.run(command, capture_output=True, text=True)
    assert missing.returncode != 0
    with zipfile.ZipFile(archive, "a") as bundle:
        bundle.writestr("app/third-party/runtime-inventory.json", json.dumps(expected))
    matching = subprocess.run(command, capture_output=True, text=True)
    assert matching.returncode == 0, matching.stderr
    expected["packages"]["wolfi"]["example"]["license"] = "different"
    baseline.write_text(json.dumps(expected), encoding="utf-8")
    changed = subprocess.run(command, capture_output=True, text=True)
    assert changed.returncode != 0
    assert "Bundled image license inventory differs" in changed.stderr


def test_required_upstream_notices_match_and_are_valid(tmp_path):
    image_export = tmp_path / "image.zip"
    make_notices(image_export)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"packages": inventory(image_export)}), encoding="utf-8")
    notices = tmp_path / "upstream.zip"
    with zipfile.ZipFile(notices, "w") as archive:
        archive.writestr("manifest.json", "{}")
        archive.writestr("example/LICENSE", "License text")
    command = [sys.executable, "scripts/check_image_licenses.py", str(image_export), str(baseline),
               "--require-bundled-notices", str(notices)]
    missing = subprocess.run(command, capture_output=True, text=True)
    assert missing.returncode != 0
    assert "missing bundled upstream notices" in missing.stderr
    with zipfile.ZipFile(image_export, "a") as archive:
        archive.writestr("app/third-party/upstream-notices.zip", notices.read_bytes())
    matching = subprocess.run(command, capture_output=True, text=True)
    assert matching.returncode == 0, matching.stderr
    notices.write_bytes(b"changed")
    changed = subprocess.run(command, capture_output=True, text=True)
    assert changed.returncode != 0
    assert "differ from the reviewed archive" in changed.stderr


def test_required_common_license_files_are_present_and_match(tmp_path):
    image_export = tmp_path / "image.zip"
    make_notices(image_export)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"packages": inventory(image_export)}), encoding="utf-8")
    common = tmp_path / "common"
    common.mkdir()
    (common / "tomllib-MIT").write_bytes(b"reviewed license")
    command = [sys.executable, "scripts/check_image_licenses.py", str(image_export), str(baseline),
               "--require-bundled-common", str(common)]
    missing = subprocess.run(command, capture_output=True, text=True)
    assert missing.returncode != 0
    assert "missing common license" in missing.stderr
    with zipfile.ZipFile(image_export, "a") as archive:
        archive.writestr("app/third-party/common-licenses/tomllib-MIT", b"reviewed license")
    matching = subprocess.run(command, capture_output=True, text=True)
    assert matching.returncode == 0, matching.stderr
    (common / "tomllib-MIT").write_bytes(b"changed license")
    changed = subprocess.run(command, capture_output=True, text=True)
    assert changed.returncode != 0
    assert "common license differs" in changed.stderr


def test_required_image_notice_is_present_and_matches(tmp_path):
    image_export = tmp_path / "image.zip"
    make_notices(image_export)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"packages": inventory(image_export)}), encoding="utf-8")
    notice = tmp_path / "NOTICE.md"
    notice.write_bytes(b"reviewed notice")
    command = [sys.executable, "scripts/check_image_licenses.py", str(image_export), str(baseline),
               "--require-bundled-notice", str(notice)]
    missing = subprocess.run(command, capture_output=True, text=True)
    assert missing.returncode != 0
    assert "missing the bundled notice" in missing.stderr
    with zipfile.ZipFile(image_export, "a") as archive:
        archive.writestr("app/third-party/NOTICE.md", b"reviewed notice")
    matching = subprocess.run(command, capture_output=True, text=True)
    assert matching.returncode == 0, matching.stderr
    notice.write_bytes(b"changed notice")
    changed = subprocess.run(command, capture_output=True, text=True)
    assert changed.returncode != 0
    assert "Bundled image notice differs" in changed.stderr
