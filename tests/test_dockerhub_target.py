import io
import json
import urllib.error

import pytest

from scripts.check_dockerhub_target import DockerHubRedirects, REPOSITORY_URL, check


class Opener:
    def __init__(self, *, private=True, tag_exists=False, repo_exists=True):
        self.private, self.tag_exists, self.repo_exists = private, tag_exists, repo_exists

    def open(self, request, timeout):
        url = request.full_url
        if url.endswith("/auth/token"):
            return io.BytesIO(json.dumps({"access_token": "test-token"}).encode())
        if url == REPOSITORY_URL:
            if not self.repo_exists:
                raise urllib.error.HTTPError(url, 404, "not found", {}, None)
            return io.BytesIO(json.dumps({"is_private": self.private}).encode())
        if url.startswith(REPOSITORY_URL + "tags/") and not self.tag_exists:
            raise urllib.error.HTTPError(url, 404, "not found", {}, None)
        if url.startswith(REPOSITORY_URL + "tags/"):
            return io.BytesIO(b"{}")
        raise AssertionError(url)


def test_requires_private_repository_and_unused_tag():
    check("dummy-token", Opener())
    check("dummy-token", Opener(), "verification-123-1")
    with pytest.raises(ValueError, match="private"):
        check("dummy-token", Opener(private=False))
    with pytest.raises(ValueError, match="already exists"):
        check("dummy-token", Opener(tag_exists=True))
    with pytest.raises(ValueError, match="Create a private"):
        check("dummy-token", Opener(repo_exists=False))
    with pytest.raises(ValueError, match="token is missing"):
        check(None, Opener())
    with pytest.raises(ValueError, match="Invalid Docker Hub staging tag"):
        check("dummy-token", Opener(), "latest")
    with pytest.raises(ValueError, match="already exists"):
        check("dummy-token", Opener(tag_exists=True), "verification-123-1")


def test_rejects_redirects_that_could_leak_credentials():
    with pytest.raises(ValueError, match="another host"):
        DockerHubRedirects().redirect_request(None, None, 302, "", {}, "https://example.com/")
    with pytest.raises(ValueError, match="another host"):
        DockerHubRedirects().redirect_request(None, None, 302, "", {}, "http://hub.docker.com/")
