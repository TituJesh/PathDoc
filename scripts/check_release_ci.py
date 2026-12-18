"""Fail unless the selected release commit passed every required CI job."""

import json
import os
import re
import urllib.parse
import urllib.request

REPOSITORY = "TituJesh/PathDoc"
RELEASE_REF = "refs/tags/v0.1.0rc1"
REQUIRED = {
    *(f"test ({os_name}, {version})" for os_name in ("ubuntu-latest", "macos-latest", "windows-latest")
      for version in ("3.11", "3.12", "3.13", "3.14")),
    "test (ubuntu-latest, 3.15)",
    "security", "image", "sign",
}


def validate_context(environment):
    sha = environment.get("GITHUB_SHA", "")
    if environment.get("GITHUB_REPOSITORY") != REPOSITORY:
        raise ValueError("Unexpected release repository")
    if environment.get("GITHUB_REF") != RELEASE_REF:
        raise ValueError("Select the v0.1.0rc1 tag for this prerelease")
    if environment.get("RELEASE_CONFIRMATION") != "publish-0.1.0rc1":
        raise ValueError("Release confirmation does not match the prerelease")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Invalid release commit SHA")
    return sha


def select_run(runs, sha):
    matching = [run for run in runs if run.get("head_sha") == sha and run.get("event") == "push"]
    if not matching:
        raise ValueError("No push CI run exists for the release commit")
    newest = max(matching, key=lambda run: run.get("id", 0))
    if newest.get("status") != "completed" or newest.get("conclusion") != "success":
        raise ValueError("The latest push CI run for the release commit has not succeeded")
    if not isinstance(newest.get("id"), int) or not isinstance(newest.get("run_attempt"), int):
        raise ValueError("CI run identity or attempt is missing")
    return newest


def validate_jobs(jobs):
    indexed = {}
    for job in jobs:
        name = job.get("name")
        if name in indexed:
            raise ValueError(f"Duplicate CI job: {name}")
        indexed[name] = job
    missing = REQUIRED - indexed.keys()
    if missing:
        raise ValueError("Required CI jobs missing: " + ", ".join(sorted(missing)))
    failed = sorted(name for name in REQUIRED if indexed[name].get("status") != "completed"
                    or indexed[name].get("conclusion") != "success")
    if failed:
        raise ValueError("Required CI jobs did not pass: " + ", ".join(failed))


def fetch(path, token):
    request = urllib.request.Request(
        "https://api.github.com/" + path,
        headers={"Accept": "application/vnd.github+json", "Authorization": "Bearer " + token,
                 "User-Agent": "PathDoc-release-check"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def main():
    sha = validate_context(os.environ)
    token = os.environ.get("GH_TOKEN")
    if not token:
        raise ValueError("GitHub API token is missing")
    query = urllib.parse.urlencode({"head_sha": sha, "event": "push", "per_page": 100})
    runs = fetch(f"repos/{REPOSITORY}/actions/workflows/ci.yml/runs?{query}", token)["workflow_runs"]
    run = select_run(runs, sha)
    jobs = fetch(f"repos/{REPOSITORY}/actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100", token)["jobs"]
    validate_jobs(jobs)
    print(f"Verified all {len(REQUIRED)} required CI jobs for commit {sha} in run {run['id']}.")


if __name__ == "__main__":
    main()
