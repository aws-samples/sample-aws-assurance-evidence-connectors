"""Atlassian Confluence Cloud connector."""

from __future__ import annotations

import html
import re
import urllib.parse
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator, Mapping, Optional

from ..config import ConfigError, connector_settings, resolve_secret
from ..core import (
    MAX_EVIDENCE_BYTES,
    Document,
    Probe,
    SkipReason,
    sanitize_title,
    stable_title,
)
from .atlassian import (
    AtlassianSession,
    NotVisible,
    PdfRenderError,
    ResponseTooLarge,
    attachment_document,
    html_to_pdf,
)

_PAGE_IN_PATH = re.compile(r"/pages/(\d+)")
_PAGE_IN_QUERY = re.compile(r"[?&]pageId=(\d+)")
_TINY_LINK = re.compile(r"/x/([A-Za-z0-9_-]+)")
_WIKI_PATHS = ("/wiki/", "/x/", "/display/", "/pages/")


def text_of(markup: str) -> str:
    """Visible text of an HTML/XHTML fragment, whitespace collapsed."""
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", markup))).strip()


def placeholder_ratio(storage: str) -> float:
    """Share of a page's text that is unfilled template placeholder text.

    ``export_view`` strips ``ac:placeholder`` elements, so their text is only
    visible in ``storage``. A high ratio means the page is an unfilled
    template, which must not be uploaded as authored policy.
    """
    total = len(text_of(storage))
    if not total:
        return 0.0
    placeholders = re.findall(
        r"<ac:placeholder[^>]*>(.*?)</ac:placeholder>", storage, re.S
    )
    return sum(len(text_of(p)) for p in placeholders) / total


#: Confluence assigns a fresh random id to expand-macro elements on every
#: render (expander-2142243852 vs expander-1240306227 for the same page
#: version), so raw export_view bytes differ between fetches of the same page.
_VOLATILE_RENDER_IDS = re.compile(r'\b(expander(?:-control|-content)?)-\d+\b')


def stable_html(body: str) -> str:
    """Make export_view bytes a function of the page content, not the render.

    Without this, every
    fetch of a page containing an expand macro would create a new evidence
    version for unchanged content.
    """
    # Only the expand-macro nonce is known to be render-unstable.
    return _VOLATILE_RENDER_IDS.sub(r"\1", body)


@dataclass(frozen=True)
class ConfluenceSettings:
    site: str
    email: str
    token: str
    timeout: float = 30.0
    include_descendants: bool = True
    include_attachments: bool = True
    max_pages_per_link: int = 25
    placeholder_ratio_threshold: float = 0.30

    @property
    def host(self) -> str:
        return urllib.parse.urlsplit(self.site).netloc.lower()


class ConfluenceConnector:
    """Resolves Confluence page links into evidence documents."""

    id = "confluence"

    def __init__(self, settings: ConfluenceSettings) -> None:
        self.s = settings
        self._http = AtlassianSession(
            settings.site, settings.email, settings.token, settings.timeout
        )

    # -- construction --------------------------------------------------------

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> "ConfluenceConnector":
        missing = [k for k in ("site", "email", "token") if not cfg.get(k)]
        if missing:
            raise ConfigError(
                f"connector 'confluence' needs {', '.join(missing)} "
                "(token as env:NAME or secretsmanager:ARN)"
            )
        site = str(cfg["site"]).rstrip("/")
        if not site.startswith("https://"):
            raise ConfigError("connector 'confluence' site must be an https:// URL")

        return cls(
            ConfluenceSettings(
                site=site,
                email=str(cfg["email"]),
                token=resolve_secret(str(cfg["token"])),
                **connector_settings(
                    "confluence", cfg, spec=ConfluenceSettings,
                    consumed=("site", "email", "token"),
                ),
            )
        )

    # -- Connector protocol --------------------------------------------------

    def matches(self, url: str) -> bool:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return False
        if parts.netloc.lower() != self.s.host:
            return False
        return any(p in parts.path for p in _WIKI_PATHS)

    def fetch(self, url: str) -> Iterable[Document]:
        try:
            page_id = self._page_id(url)
        except NotVisible:
            # A private or deleted tiny link is an access problem, not an
            # unrecognised URL shape.
            yield self._skip(url[:64], SkipReason.NOT_FOUND_OR_NO_ACCESS)
            return
        except Exception:
            yield self._skip(url[:64], SkipReason.FETCH_FAILED)
            return
        if not page_id:
            yield self._skip(url, SkipReason.UNSUPPORTED_LINK)
            return

        page_ids = [page_id]
        if self.s.include_descendants:
            try:
                page_ids += self._descendants(page_id)
            except NotVisible:
                yield self._skip(
                    sanitize_title(f"page-{page_id}-descendants", "html"),
                    SkipReason.NOT_FOUND_OR_NO_ACCESS,
                )
            except Exception:
                # Subtree size is unknown; report the gap rather than quietly
                # processing only the root.
                yield self._skip(
                    sanitize_title(f"page-{page_id}-descendants", "html"),
                    SkipReason.FETCH_FAILED,
                )
        truncated = len(page_ids) - self.s.max_pages_per_link
        if truncated > 0:
            page_ids = page_ids[: self.s.max_pages_per_link]
            # The cap bounds runaway trees; dropped pages must still be
            # auditable.
            yield self._skip(
                sanitize_title(f"page-{page_id}-tree-truncated-{truncated}", "html"),
                SkipReason.TOO_LARGE,
            )

        for pid in page_ids:
            yield from self._documents_for_page(pid, url)

    def probe(self, url: str) -> Optional[list[Probe]]:
        """The stable title and version of the one page ``url`` names, from
        a metadata read of the page without its body.

        None when the link would yield more than that page: with descendants
        or attachments enabled, one ``limit=1`` listing each shows whether
        any exist, and any does. None also for a page with no version number
        and on any error. A probe is an optimization; the fetch path reports
        failures with the full skip vocabulary. Never raises.
        """
        try:
            page_id = self._page_id(url)
            if not page_id:
                return None
            page = self._api(f"/wiki/api/v2/pages/{page_id}?include-version=true")
            version = (page.get("version") or {}).get("number")
            if not isinstance(version, int) or isinstance(version, bool):
                return None
            if self.s.include_descendants and self._any(
                    f"/wiki/api/v2/pages/{page_id}/descendants?limit=1"):
                return None
            if self.s.include_attachments and self._any(
                    f"/wiki/api/v2/pages/{page_id}/attachments?limit=1"):
                return None
            title = page.get("title") or f"page-{page_id}"
            return [Probe(title=self._page_title(page_id, title), marker=str(version),
                          legacy=self._page_document_name(title, version))]
        except Exception:
            return None

    # -- link resolution -----------------------------------------------------

    def _page_id(self, url: str) -> Optional[str]:
        if m := _PAGE_IN_PATH.search(url):
            return m.group(1)
        if m := _PAGE_IN_QUERY.search(url):
            return m.group(1)
        if _TINY_LINK.search(url):
            return self._follow_tiny_link(url)
        return None

    def _follow_tiny_link(self, url: str) -> Optional[str]:
        location = self._http.redirect_location(url) or ""
        m = _PAGE_IN_PATH.search(location) or _PAGE_IN_QUERY.search(location)
        return m.group(1) if m else None

    # -- fetching ------------------------------------------------------------

    def _documents_for_page(self, page_id: str, source_url: str) -> Iterator[Document]:
        try:
            page = self._api(
                f"/wiki/api/v2/pages/{page_id}"
                "?body-format=export_view&include-version=true"
            )
        except NotVisible:
            yield self._skip(f"page-{page_id}", SkipReason.NOT_FOUND_OR_NO_ACCESS)
            return
        except ResponseTooLarge:
            yield self._skip(f"page-{page_id}", SkipReason.TOO_LARGE)
            return
        except Exception:
            yield self._skip(f"page-{page_id}", SkipReason.FETCH_FAILED)
            return

        title = page.get("title") or f"page-{page_id}"
        version = (page.get("version") or {}).get("number", 1)
        body = ((page.get("body") or {}).get("export_view") or {}).get("value", "") or ""
        body = stable_html(body)
        provenance = {
            "connector": self.id,
            "site": self.s.site,
            "page_id": page_id,
            "page_title": title,
            "version": version,
            "space_id": page.get("spaceId"),
            "last_modified_by": (page.get("version") or {}).get("authorId"),
            "source_url": f"{self.s.site}/wiki/pages/viewpage.action?pageId={page_id}",
            "requested_url": source_url,
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }
        # Skips keep the earlier title; only accepted pages need a stable id.
        name = self._page_document_name(title, version)

        if not text_of(body):
            yield self._skip(name, SkipReason.NO_CONTENT, provenance)
        else:
            # The template gate needs the storage body (placeholders are only
            # visible there). If that fetch fails, template-ness is unknown,
            # so fail closed rather than upload a possible unfilled template.
            try:
                storage = ((self._api(
                    f"/wiki/api/v2/pages/{page_id}?body-format=storage"
                ).get("body") or {}).get("storage") or {}).get("value", "") or ""
            except Exception:
                storage = None
            if storage is None:
                yield self._skip(name, SkipReason.FETCH_FAILED, provenance)
            else:
                ratio = placeholder_ratio(storage)
                provenance = {**provenance, "placeholder_ratio": round(ratio, 3)}

                if ratio >= self.s.placeholder_ratio_threshold:
                    yield self._skip(name, SkipReason.UNFILLED_TEMPLATE, provenance)
                elif len(body.encode()) > MAX_EVIDENCE_BYTES:
                    # Oversized markup is skipped before rendering; rendering
                    # it would take minutes just to prove it is over the limit.
                    yield self._skip(name, SkipReason.TOO_LARGE, provenance)
                else:
                    # Render after the gates; size-check the PDF because the
                    # PDF is what uploads.
                    try:
                        content = html_to_pdf(
                            f"<h1>{html.escape(title)}</h1>{body}"
                        )
                    except PdfRenderError as e:
                        yield self._skip(
                            name, SkipReason.FETCH_FAILED,
                            {**provenance, "pdf_render_error": str(e)},
                        )
                    else:
                        if len(content) > MAX_EVIDENCE_BYTES:
                            yield self._skip(name, SkipReason.TOO_LARGE, provenance)
                        else:
                            yield Document(
                                name=self._page_title(page_id, title),
                                mime="application/pdf", content=content,
                                provenance=provenance,
                                key=self._page_key(page_id),
                                marker=str(version),
                                legacy_name=name,
                            )

        if self.s.include_attachments:
            yield from self._attachments(page_id, title, provenance)

    def _attachments(
        self, page_id: str, page_title: str, page_provenance: Mapping[str, Any]
    ) -> Iterator[Document]:
        try:
            attachments = list(
                self._api_paged(f"/wiki/api/v2/pages/{page_id}/attachments")
            )
        except NotVisible:
            yield self._skip(
                sanitize_title(f"page-{page_id}-attachments", "html"),
                SkipReason.NOT_FOUND_OR_NO_ACCESS,
                page_provenance,
            )
            return
        except Exception:
            # A failed listing drops an unknown number of attachments; the
            # gap must be auditable, not silent.
            yield self._skip(
                sanitize_title(f"page-{page_id}-attachments", "html"),
                SkipReason.FETCH_FAILED,
                page_provenance,
            )
            return

        for att in attachments:
            link = att.get("downloadLink") or ""
            url = link if link.startswith("http") else f"{self.s.site}/wiki{link}"
            yield self._stable_attachment(att, attachment_document(
                filename=att.get("title") or "attachment",
                size=att.get("fileSize") or 0,
                mime=att.get("mediaType"),
                fetch=lambda u=url: self._http.get_bytes(
                    u, max_bytes=MAX_EVIDENCE_BYTES
                ),
                provenance={
                    "connector": self.id,
                    "site": self.s.site,
                    "attachment_id": att.get("id"),
                    "attachment_of_page_id": page_id,
                    "attachment_of_page_title": page_title,
                    "source_url": page_provenance.get("source_url"),
                    "retrieved_at": datetime.now(timezone.utc).isoformat(),
                },
            ))

    def _stable_attachment(self, att: Mapping[str, Any], doc: Document) -> Document:
        """Give an accepted attachment its stable title, key and marker.

        ``attachment_document`` is shared with Jira and still names the
        document by filename; that name is this attachment's earlier title,
        so it becomes ``legacy_name``. Skips and an attachment without an id
        are returned unchanged.
        """
        att_id = att.get("id")
        if not doc.accepted or not att_id:
            return doc
        key = f"confluence:{self.s.host}:attachment:{att_id}"
        name = att.get("title") or "attachment"
        stem = name.rsplit(".", 1)[0] or name  # "attachment" and ".hidden" keep their name
        ext = doc.name.rsplit(".", 1)[-1]
        return replace(
            doc,
            name=stable_title(stem, ext, key),
            key=key,
            marker=_attachment_marker(att),
            legacy_name=doc.name,
        )

    def _descendants(self, page_id: str) -> list[str]:
        """Full subtree ids. Raises on failure so the caller can tell
        NotVisible (private subtree) apart from a transient fetch failure."""
        return [
            str(r["id"])
            for r in self._api_paged(f"/wiki/api/v2/pages/{page_id}/descendants")
            if r.get("id")
        ]

    # -- HTTP ----------------------------------------------------------------

    def _api(self, path: str) -> dict[str, Any]:
        return self._http.get_json(path)

    def _any(self, path: str) -> bool:
        """True when the first page of a v2 listing has a result. Raises on
        a malformed listing, so a probe cannot read it as empty."""
        results = self._api(path).get("results")
        if not isinstance(results, list):
            raise ValueError(f"{path}: listing has no results array")
        return bool(results)

    def _api_paged(self, path: str) -> Iterator[dict[str, Any]]:
        """Follow the v2 cursor (`_links.next`) to exhaustion.

        Default page size is 25; without paging, a tree or attachment list
        larger than one page silently loses the overflow.
        """
        while path:
            page = self._api(path)
            yield from page.get("results", [])
            path = (page.get("_links") or {}).get("next") or ""

    # -- helpers -------------------------------------------------------------

    def _page_key(self, page_id: str) -> str:
        return f"confluence:{self.s.host}:page:{page_id}"

    def _page_title(self, page_id: str, title: str) -> str:
        """The evidence title of a page: the same for every version, so one
        page keeps one evidence id. Shared by fetch and ``probe``."""
        return stable_title(title, "pdf", self._page_key(page_id))

    @staticmethod
    def _page_document_name(title: str, version: int) -> str:
        # The version-in-title scheme of earlier releases. No longer the
        # evidence title; kept to produce ``Document.legacy_name`` (and the
        # names of skips), so the bridge can find what an earlier run
        # uploaded under this title.
        #
        # Bound the title before appending the version: sanitize_title
        # truncates from the end of the stem, so an unbounded title would push
        # "-v{n}" off and collapse every version of a long-named page onto one
        # evidence id. The title is the evidence id, so changing the 180 limit
        # re-titles every page over 180 characters, which the service reads as
        # a new document rather than a new version.
        return sanitize_title(f"{title[:180]}-v{version}", "pdf")

    def _skip(
        self,
        name: str,
        reason: SkipReason,
        provenance: Optional[Mapping[str, Any]] = None,
    ) -> Document:
        return Document(
            name=name,
            mime="application/pdf",
            provenance=dict(provenance or {"connector": self.id}),
            skip=reason,
        )


def _attachment_marker(att: Mapping[str, Any]) -> str:
    """The attachment's version: its version number, else the media file id
    (which changes with each upload), else the attachment id."""
    version = att.get("version")
    number = version.get("number") if isinstance(version, dict) else None
    if number is not None:
        return str(number)
    return str(att.get("fileId") or att.get("id") or "")
