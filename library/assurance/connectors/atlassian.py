"""Shared HTTP client and utilities for Atlassian Cloud connectors."""

from __future__ import annotations

import base64
import json
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping, Optional

from ..core import (
    ALLOWED_EXTENSIONS,
    MAX_EVIDENCE_BYTES,
    Document,
    SkipReason,
    sanitize_title,
)


#: Cap for API JSON bodies. A page/issue body is legal evidence up to
#: MAX_EVIDENCE_BYTES, and the JSON envelope plus string escaping inflate it,
#: so allow headroom. This bounds a pathological response without rejecting
#: legal content early.
API_JSON_CAP = 4 * MAX_EVIDENCE_BYTES


class NotVisible(Exception):
    """403 or 404. Missing and forbidden are indistinguishable to the caller."""


class ResponseTooLarge(Exception):
    """The response body exceeded the caller's cap before being fully read."""


class _StripAuthOnCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    """Drop the Authorization header when a redirect leaves the original host.

    Attachment downloads 302-redirect to a signed media CDN on another host;
    urllib re-copies headers added via add_header onto the redirected request,
    which would transmit the site's basic-auth token to that third party.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        old_parts = urllib.parse.urlsplit(req.full_url)
        new_parts = urllib.parse.urlsplit(newurl)
        cross_host = new_parts.netloc != old_parts.netloc
        # An https -> http downgrade on the same host would send the token in
        # cleartext, so treat it like a cross-host redirect.
        downgrade = old_parts.scheme == "https" and new_parts.scheme != "https"
        if cross_host or downgrade:
            new.remove_header("Authorization")
        return new


class AtlassianSession:
    def __init__(self, site: str, email: str, token: str, timeout: float = 30.0):
        self.site = site.rstrip("/")
        self.timeout = timeout
        self._auth = "Basic " + base64.b64encode(f"{email}:{token}".encode()).decode()

    def get_json(
        self, path_or_url: str, max_bytes: Optional[int] = API_JSON_CAP
    ) -> dict[str, Any]:
        return json.loads(
            self.get_bytes(path_or_url, accept="application/json", max_bytes=max_bytes)
        )

    def get_bytes(
        self,
        path_or_url: str,
        accept: str = "*/*",
        max_bytes: Optional[int] = None,
    ) -> bytes:
        """GET with bounded retry and an optional read cap.

        The cap is enforced during the read, not after: a post-read check
        would already have buffered the whole body, and declared sizes in
        listing responses are advisory.
        """
        url = (path_or_url if path_or_url.startswith("http")
               else f"{self.site}{path_or_url}")
        last: Exception = RuntimeError("no attempt made")
        for attempt in range(3):
            req = urllib.request.Request(url)
            req.add_header("Authorization", self._auth)
            req.add_header("Accept", accept)
            try:
                opener = urllib.request.build_opener(_StripAuthOnCrossHostRedirect)
                with opener.open(req, timeout=self.timeout) as r:
                    if max_bytes is None:
                        return r.read()
                    blob = r.read(max_bytes + 1)
                    if len(blob) > max_bytes:
                        raise ResponseTooLarge(url)
                    return blob
            except urllib.error.HTTPError as e:
                if e.code in (403, 404):
                    raise NotVisible(url) from e
                last = e
                if e.code not in (429, 500, 502, 503, 504):
                    raise
            except urllib.error.URLError as e:
                last = e
            if attempt < 2:
                time.sleep((2**attempt) * 0.5 + random.uniform(0, 0.3))
        raise last

    def redirect_location(self, url: str) -> Optional[str]:
        """Follow one redirect hop and return its Location, without the body.

        403/404 raise NotVisible and transient failures propagate, so the
        caller can tell a private tiny link apart from a network failure.
        """

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):  # noqa: D102
                return None

        req = urllib.request.Request(url)
        req.add_header("Authorization", self._auth)
        try:
            with urllib.request.build_opener(NoRedirect).open(
                req, timeout=self.timeout
            ) as r:
                return r.headers.get("Location")
        except urllib.error.HTTPError as e:
            if e.code in (403, 404):
                raise NotVisible(url) from e
            location = e.headers.get("Location") if e.headers else None
            if location:
                return location
            raise


def attachment_title(filename: str) -> Optional[str]:
    """The evidence title an attachment uploads as, or None for a type the
    allowlist rejects.

    Shared by ``attachment_document`` and the connectors' ``probe``: the title
    is the evidence id, so a probe deriving it differently would never match.
    """
    stem, dot, ext = filename.rpartition(".")
    ext = ext.lower() if dot else ""
    if ext not in ALLOWED_EXTENSIONS:
        return None
    return sanitize_title(stem, ext)


def attachment_document(
    *,
    filename: str,
    size: int,
    mime: Optional[str],
    fetch: Callable[[], bytes],
    provenance: Mapping[str, Any],
) -> Document:
    """Gate and fetch one attachment: type allowlist, size before and after.

    The declared size is advisory, so the post-fetch check is the one that
    binds.
    """
    stem, dot, ext = filename.rpartition(".")
    ext = ext.lower() if dot else ""
    if ext not in ALLOWED_EXTENSIONS:
        return Document(
            name=sanitize_title(stem or filename, "txt"),
            mime=mime or "application/octet-stream",
            provenance=dict(provenance),
            skip=SkipReason.DISALLOWED_TYPE,
        )
    name = sanitize_title(stem, ext)

    def skipped(reason: SkipReason) -> Document:
        return Document(name=name, mime=mime or "application/octet-stream",
                        provenance=dict(provenance), skip=reason)

    if size > MAX_EVIDENCE_BYTES:
        return skipped(SkipReason.TOO_LARGE)
    try:
        blob = fetch()
    except ResponseTooLarge:
        # declared size was under the real size; the capped read caught it
        return skipped(SkipReason.TOO_LARGE)
    except NotVisible:
        return skipped(SkipReason.NOT_FOUND_OR_NO_ACCESS)
    except Exception:
        return skipped(SkipReason.FETCH_FAILED)
    if len(blob) > MAX_EVIDENCE_BYTES:
        return skipped(SkipReason.TOO_LARGE)
    return Document(
        name=name,
        mime=mime or "application/octet-stream",
        content=blob,
        provenance=dict(provenance),
    )





# -- HTML -> PDF --------------------------------------------------------------
#
# Pages and issues are uploaded as PDF, not HTML. The renderer lives in pdf.py;
# the connectors import it from here.

from .pdf import PdfRenderError, html_to_pdf  # noqa: E402,F401  (re-exported)
