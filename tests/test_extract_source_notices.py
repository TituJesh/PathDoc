import io
import json
import tarfile
import zipfile

import pytest

from scripts import extract_source_notices as extractor


def make_source(bundle, entries, package="example"):
    bundle.mkdir()
    filename = "wolfi-" + "a" * 20 + ".tar.gz"
    with tarfile.open(bundle / filename, "w:gz") as archive:
        for name, content in entries:
            item = tarfile.TarInfo(name)
            item.size = len(content)
            archive.addfile(item, io.BytesIO(content))
    (bundle / "manifest.json").write_text(json.dumps({"files": [{"file": filename, "packages": [package]}]}), encoding="utf-8")


def test_collects_selected_notices_and_records_coverage(tmp_path, monkeypatch):
    bundle = tmp_path / "bundle"
    make_source(bundle, [("project/COPYING", b"license text"), ("project/source.c", b"code")])
    monkeypatch.setattr(extractor, "verify", lambda *args: None)
    output = tmp_path / "notices.zip"
    assert extractor.extract(bundle, tmp_path / "inventory", tmp_path / "image.zip", output) == (1, 0)
    with zipfile.ZipFile(output) as result:
        manifest = json.loads(result.read("manifest.json"))
        assert len(manifest["files"]) == 1
        assert result.read(manifest["files"][0]["file"]) == b"license text"
        assert list(manifest["archive_notice_counts"].values()) == [1]


def test_rejects_unsafe_notice_path_without_leaving_output(tmp_path, monkeypatch):
    bundle = tmp_path / "bundle"
    make_source(bundle, [("../COPYING", b"bad")])
    monkeypatch.setattr(extractor, "verify", lambda *args: None)
    output = tmp_path / "notices.zip"
    with pytest.raises(ValueError, match="Unsafe"):
        extractor.extract(bundle, tmp_path / "inventory", tmp_path / "image.zip", output)
    assert not output.exists()


def test_includes_certificate_data_with_its_license_header(tmp_path, monkeypatch):
    bundle = tmp_path / "bundle"
    make_source(bundle, [("project/certdata.txt", b"MPL license header")], package="ca-certificates-bundle")
    monkeypatch.setattr(extractor, "verify", lambda *args: None)
    output = tmp_path / "notices.zip"
    assert extractor.extract(bundle, tmp_path / "inventory", tmp_path / "image.zip", output) == (1, 0)


def test_includes_uuid_source_copyright_notices(tmp_path, monkeypatch):
    bundle = tmp_path / "bundle"
    make_source(bundle, [("project/libuuid/src/generate.c", b"copyright and license header"),
                         ("project/other/src/unrelated.c", b"unrelated source")], package="libuuid")
    monkeypatch.setattr(extractor, "verify", lambda *args: None)
    output = tmp_path / "notices.zip"
    assert extractor.extract(bundle, tmp_path / "inventory", tmp_path / "image.zip", output) == (1, 0)
    with zipfile.ZipFile(output) as result:
        manifest = json.loads(result.read("manifest.json"))
        assert manifest["files"][0]["source_path"] == "project/libuuid/src/generate.c"
        assert result.read(manifest["files"][0]["file"]) == b"copyright and license header"
