"""Check integrity and a specific attribution in the CPython notice bundle."""

import hashlib
import json
from pathlib import Path
from zipfile import ZipFile


def test_extension_notice_archive_manifest():
    path = Path(__file__).resolve().parents[1] / "licenses/common/cpython-extension-notices.zip"
    with ZipFile(path) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        assert set(archive.namelist()) == {"Modules/" + name for name in manifest} | {"manifest.json"}
        for name, digest in manifest.items():
            assert hashlib.sha256(archive.read("Modules/" + name)).hexdigest() == digest
        notice = archive.read("Modules/_cursesmodule.c")
        assert b"Copyright 1996,1997 by Oliver Andrich" in notice
        assert b"The above copyright notice and this permission notice shall be included" in notice
