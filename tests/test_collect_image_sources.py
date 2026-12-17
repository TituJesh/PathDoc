import gzip
import hashlib
import io
import json
import zipfile

import pytest

from scripts import collect_image_sources as collector
from scripts import verify_source_bundle as bundle_verifier
from scripts.check_image_licenses import inventory
from scripts.verify_source_bundle import verify
from test_image_license_inventory import make_notices


class Response(io.BytesIO):
    def __init__(self, content, url):
        super().__init__(content)
        self.url = url

    def geturl(self):
        return self.url


def test_collects_and_hashes_sources_without_claiming_completeness(tmp_path, monkeypatch):
    content = gzip.compress(b"source archive fixture")
    digest = hashlib.sha256(content).hexdigest()
    inventory = {"packages": {
        "wolfi": {"example": {"sources": ["https://sources.example/wolfi.tar.gz"]},
                  "no-source": {"sources": []}},
        "python": {"sample": {"version": "1.0"}},
    }}
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(inventory), encoding="utf-8")

    def fake_open(url):
        if url.startswith("https://pypi.org/"):
            data = {"info": {"name": "sample", "version": "1.0"}, "urls": [{"packagetype": "sdist",
                    "url": "https://sources.example/python.tar.gz", "digests": {"sha256": digest}}]}
            return Response(json.dumps(data).encode(), url)
        return Response(content, url)

    monkeypatch.setattr(collector, "open_url", fake_open)
    output = tmp_path / "sources"
    manifest = collector.collect(path, output)
    assert len(manifest["files"]) == 2
    assert manifest["missing_wolfi_source_urls"] == ["no-source"]
    assert all(item["sha256"] == digest for item in manifest["files"])
    assert (output / "manifest.json").is_file()
    with pytest.raises(ValueError, match="empty"):
        collector.collect(path, output)


def test_rejects_wrong_hash_and_keeps_existing_file(tmp_path, monkeypatch):
    content = gzip.compress(b"source archive fixture")
    monkeypatch.setattr(collector, "open_url", lambda url: Response(content, url))
    target = tmp_path / "source.tar.gz"
    with pytest.raises(ValueError, match="SHA-256"):
        collector.fetch("https://sources.example/archive.tar.gz", target, "0" * 64)
    assert not target.exists()
    assert not target.with_name(target.name + ".part").exists()
    target.write_bytes(b"existing")
    with pytest.raises(FileExistsError):
        collector.fetch("https://sources.example/archive.tar.gz", target)
    assert target.read_bytes() == b"existing"


def test_bundle_verifier_rejects_tampering_and_missing_sources(tmp_path, monkeypatch):
    content = gzip.compress(b"fixture")
    digest = hashlib.sha256(content).hexdigest()
    notices = tmp_path / "notices.zip"
    make_notices(notices)
    inventory_file = tmp_path / "inventory.json"
    inventory_file.write_text(json.dumps({"packages": inventory(notices)}), encoding="utf-8")

    def fake_open(url):
        if url.startswith("https://pypi.org/"):
            data = {"info": {"name": "demo", "version": "1"}, "urls": [{"packagetype": "sdist",
                    "url": "https://example.com/python.tar.gz", "digests": {"sha256": digest}}]}
            return Response(json.dumps(data).encode(), url)
        return Response(content, url)

    monkeypatch.setattr(collector, "open_url", fake_open)
    bundle = tmp_path / "bundle"
    manifest = collector.collect(inventory_file, bundle)
    assert verify(bundle, inventory_file, notices) == (2, [])
    inventory_file.write_text(json.dumps({"packages": inventory(notices)}, indent=2) + "\n", encoding="utf-8")
    assert verify(bundle, inventory_file, notices) == (2, [])
    monkeypatch.setattr(bundle_verifier, "pypi_source", lambda name, version: ("https://example.com/python.tar.gz", digest))
    assert verify(bundle, inventory_file, notices, verify_pypi=True) == (2, [])
    monkeypatch.setattr(bundle_verifier, "pypi_source", lambda name, version: ("https://example.com/python.tar.gz", "0" * 64))
    with pytest.raises(ValueError, match="current PyPI metadata"):
        verify(bundle, inventory_file, notices, verify_pypi=True)
    first = bundle / manifest["files"][0]["file"]
    first.write_bytes(b"tampered")
    with pytest.raises(ValueError, match="changed"):
        verify(bundle, inventory_file, notices)
    first.unlink()
    manifest["files"].pop(0)
    (bundle / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="cover"):
        verify(bundle, inventory_file, notices)


def test_image_source_checksum_is_enforced_even_if_manifest_is_rewritten(tmp_path, monkeypatch):
    content = gzip.compress(b"original source")
    digest = hashlib.sha256(content).hexdigest()
    notices = tmp_path / "notices.zip"
    make_notices(notices)
    with zipfile.ZipFile(notices) as old:
        files = {name: old.read(name) for name in old.namelist()}
    document_name = "var/lib/db/sbom/example.spdx.json"
    document = json.loads(files[document_name])
    document["packages"][1]["checksums"] = [{"algorithm": "SHA256", "checksumValue": digest}]
    files[document_name] = json.dumps(document).encode()
    with zipfile.ZipFile(notices, "w") as archive:
        for name, value in files.items():
            archive.writestr(name, value)
    inventory_file = tmp_path / "inventory.json"
    inventory_file.write_text(json.dumps({"packages": inventory(notices)}), encoding="utf-8")
    def fake_open(url):
        if url.startswith("https://pypi.org/"):
            data = {"info": {"name": "demo", "version": "1"}, "urls": [{"packagetype": "sdist", "url": "https://example.com/python.tar.gz", "digests": {"sha256": digest}}]}
            return Response(json.dumps(data).encode(), url)
        return Response(content, url)
    monkeypatch.setattr(collector, "open_url", fake_open)
    bundle = tmp_path / "sources"
    collector.collect(inventory_file, bundle)
    assert verify(bundle, inventory_file, notices) == (2, [])
    manifest_path = bundle / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    item = next(x for x in manifest["files"] if x["ecosystem"] == "wolfi")
    replacement = gzip.compress(b"changed source")
    (bundle / item["file"]).write_bytes(replacement)
    item["sha256"] = hashlib.sha256(replacement).hexdigest()
    item["size"] = len(replacement)
    manifest_path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="SPDX checksum"):
        verify(bundle, inventory_file, notices)
