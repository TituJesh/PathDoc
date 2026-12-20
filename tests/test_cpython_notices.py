import hashlib
import json
import zipfile

import pytest

from scripts.collect_cpython_notices import collect


def test_collection_retains_notice_bearing_source_and_manifest(tmp_path):
    files = {
        "optparse.py": b"# Copyright Example\n",
        "pkg/module.py": b"# Permission is hereby granted\n",
        "unrelated.py": b"value = 1\n",
    }
    output = tmp_path / "notices.zip"
    assert collect(files, output) == 2
    with zipfile.ZipFile(output) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        assert set(manifest) == {"optparse.py", "pkg/module.py"}
        for name in manifest:
            assert archive.read("stdlib/" + name) == files[name]
            assert manifest[name] == hashlib.sha256(files[name]).hexdigest()


def test_collection_rejects_unsafe_paths(tmp_path):
    with pytest.raises(ValueError, match="Invalid standard-library path"):
        collect({"optparse.py": b"copyright", "../outside.py": b"copyright"}, tmp_path / "out.zip")
