"""Check that the distributed Rust notice archive remains internally consistent."""

import hashlib
import json
from pathlib import Path
from zipfile import ZipFile


def test_rust_notice_archive_manifest():
    path = Path(__file__).resolve().parents[1] / "licenses/common/pydantic-core-rust-notices.zip"
    with ZipFile(path) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        assert len(manifest["packages"]) == 101
        assert set(archive.namelist()) == set(manifest["files"]) | {"manifest.json"}
        for name, digest in manifest["files"].items():
            assert hashlib.sha256(archive.read(name)).hexdigest() == digest
        assert "crates/icu_collections-1.5.0/LICENSE" in manifest["files"]
        assert "crates/unicode-ident-1.0.12/LICENSE-UNICODE" in manifest["files"]
