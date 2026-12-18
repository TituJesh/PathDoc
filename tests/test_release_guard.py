import pytest

from scripts.check_release_ci import REQUIRED, select_run, validate_context, validate_jobs


SHA = "a" * 40


def run(identifier, *, sha=SHA, status="completed", conclusion="success", event="push"):
    return {"id": identifier, "head_sha": sha, "status": status,
            "conclusion": conclusion, "event": event, "run_attempt": 1}


def test_release_context_requires_exact_tag_and_confirmation():
    context = {"GITHUB_REPOSITORY": "TituJesh/PathDoc", "GITHUB_REF": "refs/tags/v0.1.0rc1",
               "GITHUB_SHA": SHA, "RELEASE_CONFIRMATION": "publish-0.1.0rc1"}
    assert validate_context(context) == SHA
    for key in ("GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA", "RELEASE_CONFIRMATION"):
        with pytest.raises(ValueError):
            validate_context({**context, key: "unexpected"})


def test_latest_ci_run_must_pass_for_exact_commit():
    assert select_run([run(1), run(2, sha="b" * 40)], SHA)["id"] == 1
    with pytest.raises(ValueError, match="latest"):
        select_run([run(1), run(3, status="in_progress", conclusion=None)], SHA)
    with pytest.raises(ValueError, match="No push"):
        select_run([run(1, event="pull_request")], SHA)


def test_all_required_jobs_must_succeed():
    jobs = [{"name": name, "status": "completed", "conclusion": "success"} for name in REQUIRED]
    validate_jobs(jobs)
    with pytest.raises(ValueError, match="missing"):
        validate_jobs(jobs[1:])
    with pytest.raises(ValueError, match="did not pass"):
        validate_jobs([{**jobs[0], "conclusion": "skipped"}, *jobs[1:]])
    with pytest.raises(ValueError, match="Duplicate"):
        validate_jobs([*jobs, jobs[0]])
