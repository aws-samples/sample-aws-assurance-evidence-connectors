"""Atlassian Jira Cloud connector."""

from __future__ import annotations

import dataclasses
import html
import re
import urllib.parse
from dataclasses import dataclass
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
    attachment_title,
    html_to_pdf,
)

_ISSUE_KEY = re.compile(r"\b([A-Z][A-Z0-9]+-\d+)\b")


def _issue_marker(fields: Mapping[str, Any]) -> str:
    """The issue's version: the compact digits of ``updated`` (second
    resolution). Empty when Jira returned no ``updated``."""
    return re.sub(r"[^0-9]", "", fields.get("updated") or "")[:14]


def _issue_source_key(host: str, key: str) -> str:
    """The composed issue's identity: stable across versions and renames."""
    return f"jira:{host}:issue:{key}"


def _composed_title(host: str, key: str, fields: Mapping[str, Any]) -> str:
    """Evidence title of the composed-issue document.

    Shared by ``fetch`` and ``probe``: the title is the evidence id, and the
    probe decides whether to skip a fetch by looking that id up. A second
    implementation could drift, and a drifted probe never matches, so
    everything would be silently re-fetched forever.

    The title carries no version: one issue keeps one evidence item, and the
    bridge uploads a new version of it when ``_issue_marker`` changes. The
    140 limit keeps titles readable; ``stable_title`` already keeps the key
    digest from being truncated off. The title is the evidence id, so
    changing the number re-titles every issue with a longer summary as a new
    document.
    """
    summary = fields.get("summary") or key
    return stable_title(f"{key}-{summary[:140]}", "pdf",
                        _issue_source_key(host, key))


def _legacy_composed_title(key: str, fields: Mapping[str, Any]) -> str:
    """The composed-issue title under the earlier version-in-title scheme.

    Kept only to fill ``Document.legacy_name``, so the bridge can move the
    control links of the item an issue had under that scheme. Must keep
    producing exactly the old bytes; do not use it for new titles.
    """
    stamp = _issue_marker(fields)
    summary = fields.get("summary") or key
    # The 140 limit kept "-u{stamp}" from being truncated off, which would
    # have merged every state of the issue onto one id.
    return sanitize_title(f"{key}-{summary[:140]}-u{stamp}", "pdf")


def _attachment_identity(
    host: str, att: Mapping[str, Any]
) -> Optional[tuple[str, str, Optional[str]]]:
    """``(title, key, marker)`` of an attachment, or None for a type the
    allowlist rejects. Shared by ``fetch`` and ``probe`` for the same reason
    as ``_composed_title``.

    Jira never edits an attachment in place (a re-upload is a new attachment
    with a new id), so the id is both the identity and the version.
    """
    filename = att.get("filename") or "attachment"
    if attachment_title(filename) is None:
        return None
    stem, dot, ext = filename.rpartition(".")
    att_id = str(att.get("id") or "")
    # An id-less attachment is not expected from Jira; key it by filename
    # rather than fail, and leave the marker unset so it is always refreshed.
    source_key = f"jira:{host}:attachment:{att_id or filename}"
    return stable_title(stem, ext.lower(), source_key), source_key, att_id or None


_FIELDS = ("summary,status,issuetype,assignee,reporter,created,updated,"
           "resolutiondate,resolution,description,attachment")


@dataclass(frozen=True)
class JiraSettings:
    site: str
    email: str
    token: str
    timeout: float = 30.0
    include_attachments: bool = True

    @property
    def host(self) -> str:
        return urllib.parse.urlsplit(self.site).netloc.lower()


class JiraConnector:
    id = "jira"

    def __init__(self, settings: JiraSettings) -> None:
        self.s = settings
        self._http = AtlassianSession(
            settings.site, settings.email, settings.token, settings.timeout
        )

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> "JiraConnector":
        missing = [k for k in ("site", "email", "token") if not cfg.get(k)]
        if missing:
            raise ConfigError(
                f"connector 'jira' needs {', '.join(missing)} "
                "(token as env:NAME or secretsmanager:ARN)"
            )
        site = str(cfg["site"]).rstrip("/")
        if not site.startswith("https://"):
            raise ConfigError("connector 'jira' site must be an https:// URL")
        return cls(JiraSettings(
            site=site, email=str(cfg["email"]),
            token=resolve_secret(str(cfg["token"])),
            **connector_settings("jira", cfg, spec=JiraSettings,
                                 consumed=("site", "email", "token")),
        ))

    # -- Connector protocol ---------------------------------------------------

    def matches(self, url: str) -> bool:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return False
        if parts.netloc.lower() != self.s.host:
            return False
        return (parts.path.startswith("/browse/")
                or parts.path.startswith("/jira/"))

    def probe(self, url: str) -> Optional[list[Probe]]:
        """The stable title and marker of every document this url would
        upload, from one metadata read, or None, meaning the caller must fetch.

        The composed issue's marker is ``updated`` to the second, and Jira
        bumps ``updated`` for any change including adding or removing an
        attachment, so that marker alone proves the issue is unchanged. The
        attachments are still returned individually: an attachment that
        failed transiently on a previous run has no evidence yet, and a probe
        that only checked the composed issue would skip its retry forever.

        Returns None on any failure. A probe is an optimization; the fetch
        path already reports failures with the full skip vocabulary.
        """
        key = self._issue_key(url)
        if not key:
            return None
        try:
            issue = self._http.get_json(
                f"/rest/api/3/issue/{key}?fields=summary,updated,attachment"
            )
            f = issue.get("fields") or {}
            # fetch titles by the returned key, which differs from the url's
            # after a move between projects
            key = issue.get("key") or key
            probes = [Probe(_composed_title(self.s.host, key, f), _issue_marker(f),
                            legacy=_legacy_composed_title(key, f))]
            if self.s.include_attachments:
                for att in f.get("attachment") or []:
                    ident = _attachment_identity(self.s.host, att)
                    if ident is not None:
                        title, _, marker = ident
                        probes.append(Probe(title, marker or "", legacy=attachment_title(
                            att.get("filename") or "attachment")))
        except Exception:
            # Also covers a malformed 200: a probe never raises.
            return None
        return probes

    def fetch(self, url: str) -> Iterable[Document]:
        key = self._issue_key(url)
        if not key:
            yield Document(name=url[:64], mime="text/html",
                           provenance={"connector": self.id},
                           skip=SkipReason.UNSUPPORTED_LINK)
            return
        try:
            issue = self._http.get_json(
                f"/rest/api/3/issue/{key}?expand=renderedFields&fields={_FIELDS}"
            )
        except NotVisible:
            yield Document(name=key, mime="text/html",
                           provenance={"connector": self.id, "issue_key": key},
                           skip=SkipReason.NOT_FOUND_OR_NO_ACCESS)
            return
        except ResponseTooLarge:
            yield Document(name=key, mime="text/html",
                           provenance={"connector": self.id, "issue_key": key},
                           skip=SkipReason.TOO_LARGE)
            return
        except Exception:
            yield Document(name=key, mime="text/html",
                           provenance={"connector": self.id, "issue_key": key},
                           skip=SkipReason.FETCH_FAILED)
            return
        # Composition parses nested fields; a malformed 200 response must
        # degrade to a skip, not raise out of the connector contract.
        # Materialize before yielding, or a mid-stream failure double-reports
        # the issue as both accepted and failed.
        try:
            documents = list(self._documents_for_issue(issue, url))
        except Exception:
            yield Document(name=key, mime="text/html",
                           provenance={"connector": self.id, "issue_key": key},
                           skip=SkipReason.FETCH_FAILED)
            return
        yield from documents

    # -- internals --------------------------------------------------------------

    @staticmethod
    def _issue_key(url: str) -> Optional[str]:
        parts = urllib.parse.urlsplit(url)
        # /browse/KEY-123 takes the key from the path; board URLs carry it as
        # ?selectedIssue=KEY-123. A bare project path has no issue to fetch.
        m = _ISSUE_KEY.search(parts.path) or _ISSUE_KEY.search(parts.query)
        return m.group(1) if m else None

    def _documents_for_issue(self, issue: dict, source_url: str) -> Iterator[Document]:
        key = issue["key"]
        f = issue.get("fields") or {}
        rendered = (issue.get("renderedFields") or {}).get("description") or ""
        updated = f.get("updated") or ""
        summary = f.get("summary") or key
        name = _composed_title(self.s.host, key, f)
        stamp = _issue_marker(f)

        provenance = {
            "connector": self.id,
            "site": self.s.site,
            "issue_key": key,
            "summary": summary,
            "status": (f.get("status") or {}).get("name"),
            "updated": updated,
            "source_url": f"{self.s.site}/browse/{key}",
            "requested_url": source_url,
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }
        markup = self._compose(key, f, rendered)
        if len(markup.encode()) > MAX_EVIDENCE_BYTES:
            # Oversized markup is skipped before rendering; rendering it would
            # take minutes just to prove it is over the limit. No early
            # return: the issue's attachments are still fetched below.
            yield Document(name=name, mime="application/pdf",
                           provenance=provenance, skip=SkipReason.TOO_LARGE)
        else:
            try:
                content = html_to_pdf(markup)
            except PdfRenderError as e:
                yield Document(name=name, mime="application/pdf",
                               provenance={**provenance, "pdf_render_error": str(e)},
                               skip=SkipReason.FETCH_FAILED)
            else:
                if len(content) > MAX_EVIDENCE_BYTES:
                    yield Document(name=name, mime="application/pdf",
                                   provenance=provenance, skip=SkipReason.TOO_LARGE)
                else:
                    yield Document(
                        name=name, mime="application/pdf", content=content,
                        provenance=provenance,
                        key=_issue_source_key(self.s.host, key),
                        marker=stamp or None,
                        legacy_name=_legacy_composed_title(key, f),
                    )

        if self.s.include_attachments:
            for att in f.get("attachment") or []:
                doc = attachment_document(
                    filename=att.get("filename") or "attachment",
                    size=att.get("size") or 0,
                    mime=att.get("mimeType"),
                    fetch=lambda a=att: self._http.get_bytes(
                        a["content"], max_bytes=MAX_EVIDENCE_BYTES
                    ),
                    provenance={
                        "connector": self.id,
                        "site": self.s.site,
                        "attachment_of_issue": key,
                        "attachment_id": att.get("id"),
                        "source_url": provenance["source_url"],
                        "retrieved_at": datetime.now(timezone.utc).isoformat(),
                    },
                )
                ident = _attachment_identity(self.s.host, att)
                if doc.accepted and ident is not None:
                    # The shared helper titles by filename alone (the old
                    # scheme, now the legacy name); re-title onto the stable
                    # identity so two same-named attachments stay apart.
                    title, source_key, marker = ident
                    doc = dataclasses.replace(
                        doc, name=title, key=source_key, marker=marker,
                        legacy_name=doc.name)
                yield doc

    def _compose(self, key: str, f: dict, rendered_description: str) -> str:
        """Deterministic HTML: same issue state must yield the same bytes.

        ``updated`` is deliberately not rendered. Jira bumps it on every
        comment or transition, and the bytes must not change for that alone;
        it is the document's marker instead.
        """

        def person(field: str) -> str:
            return ((f.get(field) or {}).get("displayName")) or "—"

        def esc(v: Any) -> str:
            return html.escape(str(v)) if v else "—"

        rows = [
            ("Type", esc((f.get("issuetype") or {}).get("name"))),
            ("Status", esc((f.get("status") or {}).get("name"))),
            ("Resolution", esc((f.get("resolution") or {}).get("name"))),
            ("Assignee", esc(person("assignee"))),
            ("Reporter", esc(person("reporter"))),
            ("Created", esc(f.get("created"))),
            ("Resolved", esc(f.get("resolutiondate"))),
        ]
        table = "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows)
        return (
            f"<h1>{esc(key)}: {esc(f.get('summary'))}</h1>"
            f"<table>{table}</table>"
            f"<h2>Description</h2>{rendered_description}"
        )
