"""Require an existing private Docker Hub repository and an unused tag."""

import json
import os
import urllib.error
import urllib.parse
import urllib.request

USERNAME = "titujeshurun"
REPOSITORY_URL = "https://hub.docker.com/v2/repositories/titujeshurun/pathdoc/"
TAG_URL = REPOSITORY_URL + "tags/0.1.0rc1"


class DockerHubRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname != "hub.docker.com":
            raise ValueError("Docker Hub authentication cannot redirect to another host")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def get_json(request, opener):
    with opener.open(request, timeout=30) as response:
        return json.load(response)


def check(token, opener):
    if not token:
        raise ValueError("Docker Hub token is missing")
    payload = json.dumps({"identifier": USERNAME, "secret": token}).encode()
    auth = urllib.request.Request("https://hub.docker.com/v2/auth/token", data=payload,
                                  headers={"Content-Type": "application/json"})
    access = get_json(auth, opener).get("access_token")
    if not isinstance(access, str) or not access:
        raise ValueError("Docker Hub did not issue an access token")
    headers = {"Authorization": "Bearer " + access, "User-Agent": "PathDoc-release-check"}
    try:
        repository = get_json(urllib.request.Request(REPOSITORY_URL, headers=headers), opener)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise ValueError("Create a private titujeshurun/pathdoc repository before staging") from None
        raise
    if repository.get("is_private") is not True:
        raise ValueError("Docker Hub repository must remain private while staging")
    try:
        get_json(urllib.request.Request(TAG_URL, headers=headers), opener)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            print("Private Docker Hub repository exists and the prerelease tag is unused.")
            return
        raise
    raise ValueError("Docker Hub prerelease tag already exists; refusing to overwrite it")


if __name__ == "__main__":
    check(os.environ.get("DOCKERHUB_TOKEN"), urllib.request.build_opener(DockerHubRedirects()))
