"""Check that the reviewed release source bundles are publicly retrievable."""

import hashlib
import os
import urllib.request

BASE = "https://github.com/TituJesh/PathDoc/releases/download/v0.1.0rc1/"
EXPECTED = {
    "pathdoc-0.1.0rc1-sources-amd64.zip": "ee0322bb065deec4980aa630a85af6c8d7642a5c3c43e04a25f797703ca19a0e",  # pragma: allowlist secret
    "pathdoc-0.1.0rc1-sources-arm64.zip": "9ca6dce04c8a8d869eba1d7a0ee102dff99ae2e428bf2c4b9a4fe85c8eac6f1b",  # pragma: allowlist secret
}
MAX_SIZE = 1024 * 1024 * 1024


class HTTPSRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise ValueError("Source bundle redirect must use HTTPS")
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def verify_sources(opener, expected=EXPECTED, *, max_size=MAX_SIZE):
    for name, expected_hash in expected.items():
        request = urllib.request.Request(BASE + name, headers={"User-Agent": "PathDoc-release-check"})
        digest = hashlib.sha256()
        size = 0
        with opener.open(request, timeout=60) as response:
            if response.status != 200:
                raise ValueError(f"Source bundle is not publicly accessible: {name}")
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > max_size:
                    raise ValueError(f"Source bundle exceeds size limit: {name}")
                digest.update(chunk)
        if not size or digest.hexdigest() != expected_hash:
            raise ValueError(f"Source bundle digest mismatch: {name}")
        print(f"Verified public source bundle: {name} ({size} bytes)")


def main():
    if os.environ.get("SOURCE_REVIEW_CONFIRMATION") != "reviewed-source-and-notices":
        raise ValueError("Source and notice review confirmation is required")
    verify_sources(urllib.request.build_opener(HTTPSRedirects()))


if __name__ == "__main__":
    main()
