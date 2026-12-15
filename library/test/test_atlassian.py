"""Shared Atlassian plumbing tests."""

import urllib.request

from assurance.connectors.atlassian import _StripAuthOnCrossHostRedirect


def _redirect(from_url: str, to_url: str) -> urllib.request.Request | None:
    handler = _StripAuthOnCrossHostRedirect()
    req = urllib.request.Request(from_url)
    req.add_header("Authorization", "Basic secret")
    import email.message

    headers = email.message.Message()
    headers["location"] = to_url
    return handler.redirect_request(req, None, 302, "Found", headers, to_url)


class TestCrossHostAuthStrip:
    def test_auth_is_dropped_when_the_redirect_leaves_the_host(self):
        # attachment downloads 302 to a signed media CDN; the token must not go
        new = _redirect(
            "https://example.atlassian.net/rest/api/3/attachment/content/1",
            "https://media.cdn.example/signed/blob?token=x",
        )
        assert new is not None
        assert not new.has_header("Authorization")

    def test_auth_is_kept_on_a_same_host_redirect(self):
        new = _redirect(
            "https://example.atlassian.net/x/AbC",
            "https://example.atlassian.net/wiki/spaces/K/pages/1/T",
        )
        assert new is not None
        assert new.get_header("Authorization") == "Basic secret"

    def test_auth_is_dropped_on_an_https_to_http_downgrade(self):
        # same host, but cleartext transport would expose the token anyway
        new = _redirect(
            "https://example.atlassian.net/rest/api/3/attachment/content/1",
            "http://example.atlassian.net/blob",
        )
        assert new is not None
        assert not new.has_header("Authorization")



class TestReadCap:
    """The size cap must bind DURING the read: a post-read check has already
    buffered the oversized body, and listing sizes are advisory."""

    def _session_serving(self, body: bytes):
        import io
        from unittest import mock

        from assurance.connectors.atlassian import AtlassianSession

        s = AtlassianSession("https://example.atlassian.net", "a@b.c", "tok")

        class FakeResponse(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        return s, mock.patch(
            "urllib.request.OpenerDirector.open",
            return_value=FakeResponse(body),
        )

    def test_body_within_cap_is_returned(self):
        s, patched = self._session_serving(b"x" * 10)
        with patched:
            assert s.get_bytes("/blob", max_bytes=100) == b"x" * 10

    def test_body_over_cap_raises_without_full_buffering(self):
        import pytest

        from assurance.connectors.atlassian import ResponseTooLarge

        s, patched = self._session_serving(b"x" * 101)
        with patched, pytest.raises(ResponseTooLarge):
            s.get_bytes("/blob", max_bytes=100)

    def test_lying_size_declaration_becomes_a_too_large_skip(self):
        from assurance.connectors.atlassian import (
            ResponseTooLarge,
            attachment_document,
        )
        from assurance.core import SkipReason

        def fetch():
            raise ResponseTooLarge("url")

        d = attachment_document(
            filename="huge.pdf", size=5,  # declared small, streams large
            mime="application/pdf", fetch=fetch, provenance={},
        )
        assert d.skip is SkipReason.TOO_LARGE
