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
        assert len(manifest["stdlib_packages"]) == 31
        assert not manifest["stdlib_source"]["unavailable"]
        assert set(archive.namelist()) == set(manifest["files"]) | {"manifest.json"}
        for name, digest in manifest["files"].items():
            assert hashlib.sha256(archive.read(name)).hexdigest() == digest
        assert "crates/icu_collections-1.5.0/LICENSE" in manifest["files"]
        assert "crates/unicode-ident-1.0.12/LICENSE-UNICODE" in manifest["files"]
        assert "crates/r-efi-5.2.0/AUTHORS" in manifest["files"]
        assert "crates/url-2.5.8/src/lib.rs" in manifest["files"]
        assert "crates/idna-1.1.0/src/lib.rs" in manifest["files"]
        assert "crates/zerocopy-0.8.25/src/lib.rs" in manifest["files"]
        additional = (
            "crates/aho-corasick-1.1.3/UNLICENSE",
            "crates/memchr-2.7.4/UNLICENSE",
            "crates/zerocopy-0.8.25/Cargo.toml.orig",
            "crates/zerocopy-0.8.25/cargo.sh",
            "crates/zerocopy-0.8.25/ci/check_all_toolchains_tested.sh",
            "crates/zerocopy-0.8.25/ci/check_fmt.sh",
            "crates/zerocopy-0.8.25/ci/check_job_dependencies.sh",
            "crates/zerocopy-0.8.25/ci/check_readme.sh",
            "crates/zerocopy-0.8.25/ci/check_todo.sh",
            "crates/zerocopy-0.8.25/ci/check_versions.sh",
            "crates/zerocopy-0.8.25/ci/release_crate_version.sh",
            "crates/zerocopy-0.8.25/githooks/pre-push",
            "crates/zerocopy-0.8.25/win-cargo.bat",
            "crates/zerocopy-derive-0.8.25/Cargo.toml.orig",
            "stdlib-crates/memchr-2.8.3/UNLICENSE",
            "stdlib-crates/rand-0.9.5/Cargo.toml.orig",
        )
        assert set(additional) <= set(manifest["files"])
        rust = f"upstream/rust-stdlib-{manifest['stdlib_source']['commit']}/"
        assert {rust + name for name in ("LICENSE-MIT", "LICENSE-APACHE", "COPYRIGHT", "library/Cargo.lock")} <= set(manifest["files"])
        official_notice = archive.read(rust + "COPYRIGHT-library.html")
        assert hashlib.sha256(official_notice).hexdigest() == "626556344c12679d7cab2c1aa2ce80de01937b62c2c88c62f0650a469be18799"  # pragma: allowlist secret
        assert "stdlib-crates/gimli-0.34.0/LICENSE-MIT" in manifest["files"]
        upstream = "upstream/wit-bindgen-f2393e6e98fa5f9236cac580db8a3fc9de6a4b70/"  # pragma: allowlist secret
        assert {upstream + name for name in ("LICENSE-MIT", "LICENSE-APACHE", "LICENSE-Apache-2.0_WITH_LLVM-exception")} <= set(manifest["files"])
