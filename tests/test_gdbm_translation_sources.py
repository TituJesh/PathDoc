"""Ensure the supplementary source bundle contains the sources it names."""
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile


def test_translation_bundle_sources_are_present_and_verified():
    path = Path(__file__).resolve().parents[1] / 'licenses/sources/gdbm-translation-sources.zip'
    with ZipFile(path) as archive:
        manifest = json.loads(archive.read('manifest.json'))
        assert len(manifest['catalogs']) == 17
        assert set(archive.namelist()) == set(manifest['files']) | {'manifest.json'}
        for name, digest in manifest['files'].items():
            assert hashlib.sha256(archive.read(name)).hexdigest() == digest
        for item in manifest['catalogs'].values():
            assert item['source'] in manifest['files']
            assert len(item['compiled_sha256']) == 64
        for language in ('ja', 'lv'):
            assert manifest['catalogs'][language]['source'] == f'merged/{language}.po'
            assert f'translation-project-current/{language}.po' in manifest['files']
        assert 'gnu-release/gdbm.pot' in manifest['files']
