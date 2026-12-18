import hashlib
import io

import pytest

from scripts.check_release_sources import HTTPSRedirects, verify_sources


class Response(io.BytesIO):
    status = 200


class Opener:
    def __init__(self, content):
        self.content = content

    def open(self, request, timeout):
        assert request.full_url.startswith("https://github.com/TituJesh/PathDoc/releases/download/")
        return Response(self.content)


def test_source_bundle_digest_and_size_are_required():
    content = b"reviewed source"
    expected = {"asset.zip": hashlib.sha256(content).hexdigest()}
    verify_sources(Opener(content), expected)
    with pytest.raises(ValueError, match="digest mismatch"):
        verify_sources(Opener(b"changed"), expected)
    with pytest.raises(ValueError, match="size limit"):
        verify_sources(Opener(content), expected, max_size=1)


def test_insecure_source_redirect_is_rejected():
    with pytest.raises(ValueError, match="HTTPS"):
        HTTPSRedirects().redirect_request(None, None, 302, "", {}, "http://example.com/source.zip")
