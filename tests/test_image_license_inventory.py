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
