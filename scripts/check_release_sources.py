"""Check that the reviewed release source bundles are publicly retrievable."""

import hashlib
import os
import urllib.request

BASE = "https://github.com/TituJesh/PathDoc/releases/download/v0.1.0rc1/"
EXPECTED = {
    "pathdoc-0.1.0rc1-sources-amd64.zip": "fe3db6b2965fb874bbf1d97f546894da63edd3024b87bc961526acc84895e0b5",  # pragma: allowlist secret
    "pathdoc-0.1.0rc1-sources-arm64.zip": "4fe7c1b2d16ff26327d5cb5de5baa1e63a10993003594b6047c1b7ac3c96ddd9",  # pragma: allowlist secret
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
