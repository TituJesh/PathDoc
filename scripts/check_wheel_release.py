"""Fail-closed checks for the separately approved wheel-only release."""
import os
import re
import urllib.parse

from scripts.check_release_ci import REPOSITORY, fetch, select_run, validate_jobs

WORKFLOW = ".github/workflows/publish-wheel-only.yml"
ENVIRONMENT = "pypi-wheel"
VERSION = "0.1.0rc1"


def validate_context(env):
    sha = env.get("GITHUB_SHA", "")
    mode = env.get("WHEEL_MODE", "")
    if env.get("GITHUB_REPOSITORY") != REPOSITORY or env.get("GITHUB_REF") != "refs/heads/main":
        raise ValueError("Wheel release must run on this repository's main branch")
    if env.get("GITHUB_EVENT_NAME") != "workflow_dispatch" or env.get("GITHUB_RUN_ATTEMPT") != "1":
        raise ValueError("Only first-attempt manual runs are permitted")
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or env.get("APPROVED_COMMIT") != sha:
        raise ValueError("Approved commit must exactly match the selected main commit")
    if env.get("WHEEL_VERSION") != VERSION or mode not in ("prepare", "publish"):
        raise ValueError("Unexpected wheel version or mode")
    if env.get("WHEEL_CONFIRMATION") != f"{mode}-wheel-{VERSION}":
        raise ValueError("Wheel-only confirmation does not match")
    if mode == "publish":
        if not re.fullmatch(r"[1-9][0-9]*", env.get("PREPARE_RUN", "")):
            raise ValueError("A valid preparation run ID is required")
        if not re.fullmatch(r"[0-9a-f]{64}", env.get("APPROVED_DIGEST", "")):
            raise ValueError("An approved wheel SHA-256 is required")
    return sha, mode


def validate_environment(environment):
    rules = environment.get("protection_rules", [])
    if environment.get("name") != ENVIRONMENT or not any(
        rule.get("type") == "required_reviewers" and rule.get("reviewers") for rule in rules
    ):
        raise ValueError("The pypi-wheel environment must require a reviewer")


def validate_prepared_run(run, sha, identifier):
    if (str(run.get("id")) != identifier or run.get("head_sha") != sha
            or run.get("head_branch") != "main" or run.get("event") != "workflow_dispatch"
            or run.get("status") != "completed" or run.get("conclusion") != "success"
            or run.get("run_attempt") != 1 or run.get("path", "").split("@", 1)[0] != WORKFLOW):
        raise ValueError("Preparation run is not a successful first-attempt run of this workflow and commit")


def validate_prepared_artifact(artifacts, sha, identifier):
    matches = [item for item in artifacts if item.get("name") == f"pathdoc-wheel-{identifier}"]
    if len(matches) != 1:
        raise ValueError("Exactly one prepared wheel artifact must be available")
    artifact = matches[0]
    run = artifact.get("workflow_run", {})
    if (artifact.get("expired") is not False or not isinstance(artifact.get("size_in_bytes"), int)
            or artifact["size_in_bytes"] <= 0 or str(run.get("id")) != identifier
            or run.get("head_sha") != sha or run.get("head_branch") != "main"):
        raise ValueError("Prepared wheel artifact is expired, empty, or from a different run")


def validate_approval(reviews):
    relevant = [review for review in reviews if any(e.get("name") == ENVIRONMENT for e in review.get("environments", []))]
    if not relevant or relevant[-1].get("state") != "approved" or not relevant[-1].get("user", {}).get("login"):
        raise ValueError("An actual pypi-wheel environment approval is required")


def check(env, github_fetch, *, require_approval=False):
    sha, mode = validate_context(env)
    if github_fetch("branches/main")["commit"]["sha"] != sha:
        raise ValueError("Main has changed since the approved commit")
    query = urllib.parse.urlencode({"head_sha": sha, "event": "push", "branch": "main", "per_page": 100})
    runs = github_fetch(f"actions/workflows/ci.yml/runs?{query}")["workflow_runs"]
    runs = [run for run in runs if run.get("head_branch") == "main"]
    run = select_run(runs, sha)
    jobs = github_fetch(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100")["jobs"]
    validate_jobs(jobs)
    if mode == "publish":
        validate_environment(github_fetch(f"environments/{ENVIRONMENT}"))
        identifier = env["PREPARE_RUN"]
        validate_prepared_run(github_fetch(f"actions/runs/{identifier}"), sha, identifier)
        query = urllib.parse.urlencode({"per_page": 100, "name": f"pathdoc-wheel-{identifier}"})
        artifacts = github_fetch(f"actions/runs/{identifier}/artifacts?{query}")["artifacts"]
        validate_prepared_artifact(artifacts, sha, identifier)
        if require_approval:
            run_id = env.get("GITHUB_RUN_ID", "")
            if not re.fullmatch(r"[1-9][0-9]*", run_id):
                raise ValueError("Current workflow run ID is invalid")
            validate_approval(github_fetch(f"actions/runs/{run_id}/approvals"))
    elif require_approval:
        raise ValueError("Approval validation is only for publish runs")
    return sha


if __name__ == "__main__":
    import sys
    token = os.environ.get("GH_TOKEN")
    if not token:
        raise ValueError("GitHub API token is required")
    require_approval = sys.argv[1:] == ["--require-approval"]
    if sys.argv[1:] not in ([], ["--require-approval"]):
        raise ValueError("Unexpected arguments")
    print("Verified wheel release context for", check(os.environ, lambda path: fetch(f"repos/{REPOSITORY}/{path}", token), require_approval=require_approval))
