import base64
import csv
import hashlib
import io
import zipfile

import pytest

from scripts.check_release_ci import REQUIRED
from scripts.check_wheel_release import check, validate_approval, validate_context, validate_environment, validate_prepared_artifact, validate_prepared_run
from scripts.verify_wheel_release import DIST, NAME, verify_wheel

SHA = "a" * 40
DIGEST = "b" * 64


def context(mode="prepare"):
    return {"GITHUB_REPOSITORY": "TituJesh/PathDoc", "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": SHA,
            "APPROVED_COMMIT": SHA, "WHEEL_MODE": mode, "WHEEL_VERSION": "0.1.0",
            "WHEEL_CONFIRMATION": f"{mode}-wheel-0.1.0", "PREPARE_RUN": "123", "APPROVED_DIGEST": DIGEST,
            "GITHUB_RUN_ID": "456"}


def test_context_rejects_wrong_branch_commit_event_attempt_and_confirmation():
    assert validate_context(context()) == (SHA, "prepare")
    for key, value in (("GITHUB_REF", "refs/heads/other"), ("APPROVED_COMMIT", "b" * 40),
                       ("GITHUB_EVENT_NAME", "push"), ("GITHUB_RUN_ATTEMPT", "2"),
                       ("WHEEL_CONFIRMATION", "publish-wheel-0.1.0"), ("WHEEL_VERSION", "0.1.0rc1")):
        with pytest.raises(ValueError):
            validate_context({**context(), key: value})
    with pytest.raises(ValueError):
        validate_context({**context("publish"), "APPROVED_DIGEST": "not-a-hash"})
    with pytest.raises(ValueError):
        validate_context({**context("publish"), "PREPARE_RUN": "123/../456"})


def test_review_and_prepare_run_must_be_valid():
    with pytest.raises(ValueError):
        validate_environment({"name": "pypi-wheel", "protection_rules": []})
    validate_environment({"name": "pypi-wheel", "protection_rules": [{"type": "required_reviewers", "reviewers": [{"type": "User"}]}]})
    with pytest.raises(ValueError):
        validate_approval([])
    with pytest.raises(ValueError):
        validate_approval([{"state": "approved", "environments": [{"name": "other"}], "user": {"login": "reviewer"}}])
    validate_approval([{"state": "approved", "environments": [{"name": "pypi-wheel"}], "user": {"login": "reviewer"}}])
    run = {"id": 123, "head_sha": SHA, "head_branch": "main", "event": "workflow_dispatch", "status": "completed",
           "conclusion": "success", "run_attempt": 1, "path": ".github/workflows/publish-wheel-only.yml@refs/heads/main"}
    validate_prepared_run(run, SHA, "123")
    for key, value in (("head_sha", "b" * 40), ("head_branch", "other"), ("run_attempt", 2),
                       ("conclusion", "failure"), ("path", ".github/workflows/other.yml")):
        with pytest.raises(ValueError):
            validate_prepared_run({**run, key: value}, SHA, "123")
    artifact = {"name": "pathdoc-wheel-123", "expired": False, "size_in_bytes": 42,
                "workflow_run": {"id": 123, "head_branch": "main", "head_sha": SHA}}
    validate_prepared_artifact([artifact], SHA, "123")
    for candidates in ([], [artifact, artifact], [{**artifact, "expired": True}], [{**artifact, "size_in_bytes": 0}]):
        with pytest.raises(ValueError):
            validate_prepared_artifact(candidates, SHA, "123")


def test_preflight_checks_exact_main_and_all_ci_jobs():
    run = {"id": 1, "head_sha": SHA, "head_branch": "main", "status": "completed", "conclusion": "success",
           "event": "push", "run_attempt": 1}
    jobs = [{"name": n, "status": "completed", "conclusion": "success"} for n in REQUIRED]
    def fetch(path):
        if path == "branches/main":
            return {"commit": {"sha": SHA}}
        if path.startswith("actions/workflows/"):
            return {"workflow_runs": [run]}
        if path == "actions/runs/1/attempts/1/jobs?per_page=100":
            return {"jobs": jobs}
        raise AssertionError(path)
    assert check(context(), fetch) == SHA
    with pytest.raises(ValueError, match="Main has changed"):
        check(context(), lambda path: {"commit": {"sha": "b" * 40}})


def test_publish_requires_matching_prepare_and_real_environment_approval():
    ci = {"id": 1, "head_sha": SHA, "head_branch": "main", "status": "completed", "conclusion": "success",
          "event": "push", "run_attempt": 1}
    jobs = [{"name": n, "status": "completed", "conclusion": "success"} for n in REQUIRED]
    prepare = {"id": 123, "head_sha": SHA, "head_branch": "main", "event": "workflow_dispatch", "status": "completed",
               "conclusion": "success", "run_attempt": 1, "path": ".github/workflows/publish-wheel-only.yml"}
    environment = {"name": "pypi-wheel", "protection_rules": [{"type": "required_reviewers", "reviewers": [{"type": "User"}]}]}
    artifacts = [{"name": "pathdoc-wheel-123", "expired": False, "size_in_bytes": 42,
                  "workflow_run": {"id": 123, "head_branch": "main", "head_sha": SHA}}]
    reviews = [{"state": "approved", "environments": [{"name": "pypi-wheel"}], "user": {"login": "reviewer"}}]
    def fetch(path):
        if path == "branches/main": return {"commit": {"sha": SHA}}
        if path.startswith("actions/workflows/"): return {"workflow_runs": [ci]}
        if path == "actions/runs/1/attempts/1/jobs?per_page=100": return {"jobs": jobs}
        if path == "actions/runs/123": return prepare
        if path == "actions/runs/123/artifacts?per_page=100&name=pathdoc-wheel-123": return {"artifacts": artifacts}
        if path == "environments/pypi-wheel": return environment
        if path == "actions/runs/456/approvals": return reviews
        raise AssertionError(path)
    assert check(context("publish"), fetch, require_approval=True) == SHA
    reviews.clear()
    with pytest.raises(ValueError, match="approval"):
        check(context("publish"), fetch, require_approval=True)
    artifacts.clear()
    with pytest.raises(ValueError, match="artifact"):
        check(context("publish"), fetch)
    environment["protection_rules"].clear()
    with pytest.raises(ValueError, match="reviewer"):
        check(context("publish"), fetch)


def make_wheel(tmp_path):
    source = tmp_path / "source"
    (source / "pathdoctor").mkdir(parents=True)
    (source / "pathdoctor" / "__init__.py").write_bytes(b"# project\n")
    (source / "LICENSE").write_bytes(b"MIT license\n")
    (source / "pyproject.toml").write_text('[project]\ndependencies = ["demo>=1,<2"]\n', encoding="utf-8")
    members = {"pathdoctor/__init__.py": b"# project\n", f"{DIST}/licenses/LICENSE": b"MIT license\n",
               f"{DIST}/METADATA": b"Name: PathDoc\nVersion: 0.1.0\nLicense-Expression: MIT\nRequires-Python: >=3.11\nRequires-Dist: demo<2,>=1\n\n",
               f"{DIST}/WHEEL": b"Root-Is-Purelib: true\nTag: py3-none-any\n\n",
               f"{DIST}/entry_points.txt": b"[console_scripts]\npathdoc = pathdoctor.cli:app\npathdoctor = pathdoctor.cli:app\n",
               f"{DIST}/top_level.txt": b"pathdoctor\n"}
    rows = []
    for name, data in members.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
        rows.append([name, "sha256=" + digest, str(len(data))])
    rows.append([f"{DIST}/RECORD", "", ""])
    out = io.StringIO(newline="")
    csv.writer(out).writerows(rows)
    members[f"{DIST}/RECORD"] = out.getvalue().encode()
    directory = tmp_path / "dist"
    directory.mkdir()
    wheel = directory / NAME
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return source, directory, wheel


def test_wheel_rejects_extra_artifacts_wrong_hash_and_tampering(tmp_path):
    source, directory, wheel = make_wheel(tmp_path)
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    assert verify_wheel(directory, source, digest) == digest
    with pytest.raises(ValueError, match="approved SHA"):
        verify_wheel(directory, source, "0" * 64)
    (directory / "unexpected.tar.gz").write_bytes(b"sdist")
    with pytest.raises(ValueError, match="exactly"):
        verify_wheel(directory, source, digest)
    (directory / "unexpected.tar.gz").unlink()
    with zipfile.ZipFile(wheel, "a") as z:
        z.writestr("unexpected.txt", "extra")
    with pytest.raises(ValueError, match="Unexpected"):
        verify_wheel(directory, source)


def test_wheel_rejects_record_and_source_mismatch(tmp_path):
    source, directory, wheel = make_wheel(tmp_path)
    (source / "pathdoctor" / "__init__.py").write_bytes(b"# changed\n")
    with pytest.raises(ValueError, match="source differs"):
        verify_wheel(directory, source)
    (source / "pathdoctor" / "__init__.py").write_bytes(b"# project\n")
    with zipfile.ZipFile(wheel) as z:
        contents = {name: z.read(name) for name in z.namelist()}
    record = f"{DIST}/RECORD"
    contents[record] = contents[record].replace(b"sha256=", b"sha256=broken", 1)
    with zipfile.ZipFile(wheel, "w") as z:
        for name, data in contents.items():
            z.writestr(name, data)
    with pytest.raises(ValueError, match="RECORD mismatch"):
        verify_wheel(directory, source)
