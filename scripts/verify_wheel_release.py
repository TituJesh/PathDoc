"""Verify the wheel-only release artifact against the checked-out sources."""
import argparse
import base64
import configparser
import csv
import hashlib
import io
import re
import tomllib
import zipfile
from email.parser import BytesParser
from email.policy import default
from pathlib import Path

VERSION = "0.1.0rc1"
NAME = f"pathdoc-{VERSION}-py3-none-any.whl"
DIST = f"pathdoc-{VERSION}.dist-info"


def verify_wheel(directory, source, expected_digest=None):
    directory, source = Path(directory), Path(source)
    files = list(directory.iterdir())
    if len(files) != 1 or files[0].name != NAME or files[0].is_symlink() or not files[0].is_file():
        raise ValueError("Release directory must contain exactly the expected wheel")
    wheel = files[0]
    if wheel.stat().st_size > 20 * 1024 * 1024:
        raise ValueError("Wheel is unexpectedly large")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    if expected_digest is not None and (not re.fullmatch(r"[0-9a-f]{64}", expected_digest) or digest != expected_digest):
        raise ValueError("Wheel does not match the approved SHA-256")
    sources = {p.relative_to(source).as_posix(): p for p in (source / "pathdoctor").glob("*.py")}
    if not sources:
        raise ValueError("Project source files are missing")
    extra = {f"{DIST}/{n}" for n in ("METADATA", "WHEEL", "entry_points.txt", "top_level.txt", "RECORD", "licenses/LICENSE")}
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist()
        if len(names) != len(set(names)) or set(names) != set(sources) | extra:
            raise ValueError("Unexpected or duplicate wheel members")
        if sum(item.file_size for item in z.infolist()) > 50 * 1024 * 1024:
            raise ValueError("Uncompressed wheel is unexpectedly large")
        for name, path in sources.items():
            if z.read(name) != path.read_bytes():
                raise ValueError(f"Wheel source differs: {name}")
        if z.read(f"{DIST}/licenses/LICENSE") != (source / "LICENSE").read_bytes():
            raise ValueError("Wheel project license differs")
        meta = BytesParser(policy=default).parsebytes(z.read(f"{DIST}/METADATA"))
        if (meta.get("Name"), meta.get("Version"), meta.get("License-Expression"), meta.get("Requires-Python")) != ("PathDoc", VERSION, "MIT", ">=3.11"):
            raise ValueError("Unexpected wheel identity, license or Python version")
        project = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        def normalize(value):
            value = re.sub(r"\s+", "", value).replace('"', "'").lower()
            requirement, separator, marker = value.partition(";")
            match = re.fullmatch(r"([a-z0-9_.-]+)(.*)", requirement)
            if not match:
                raise ValueError("Unsupported dependency metadata")
            name, constraints = match.groups()
            return name + ",".join(sorted(constraints.split(","))) + (separator + marker if separator else "")
        expected = {normalize(x) for x in project["dependencies"]}
        for extra_name, requirements in project.get("optional-dependencies", {}).items():
            expected.update(normalize(f"{x}; extra == '{extra_name}'") for x in requirements)
        actual = {normalize(x) for x in meta.get_all("Requires-Dist", [])}
        if actual != expected:
            raise ValueError("Runtime dependency metadata differs from the project")
        if set(meta.get_all("Provides-Extra", [])) != set(project.get("optional-dependencies", {})):
            raise ValueError("Wheel extras differ from the project")
        wheel_meta = BytesParser(policy=default).parsebytes(z.read(f"{DIST}/WHEEL"))
        if wheel_meta.get("Root-Is-Purelib", "").lower() != "true" or wheel_meta.get_all("Tag") != ["py3-none-any"]:
            raise ValueError("Unexpected wheel compatibility tags")
        entrypoints = configparser.ConfigParser()
        entrypoints.read_string(z.read(f"{DIST}/entry_points.txt").decode())
        if dict(entrypoints["console_scripts"]) != {"pathdoc": "pathdoctor.cli:app", "pathdoctor": "pathdoctor.cli:app"}:
            raise ValueError("Unexpected console entry points")
        if z.read(f"{DIST}/top_level.txt").decode().strip() != "pathdoctor":
            raise ValueError("Unexpected top-level package")
        rows = list(csv.reader(io.StringIO(z.read(f"{DIST}/RECORD").decode(), newline="")))
        if any(len(row) != 3 for row in rows) or len(rows) != len(names) or {row[0] for row in rows} != set(names):
            raise ValueError("Wheel RECORD does not enumerate exactly the members")
        for name, recorded, size in rows:
            if name == f"{DIST}/RECORD":
                if recorded or size:
                    raise ValueError("Wheel RECORD entry must have empty hash and size")
                continue
            content = z.read(name)
            actual_hash = "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(content).digest()).decode().rstrip("=")
            if recorded != actual_hash or size != str(len(content)):
                raise ValueError(f"Wheel RECORD mismatch: {name}")
    return digest


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    parser.add_argument("--source", default=".")
    parser.add_argument("--expected-sha256")
    args = parser.parse_args()
    result = verify_wheel(args.directory, args.source, args.expected_sha256)
    print(f"Verified {NAME}; SHA-256: {result}")
