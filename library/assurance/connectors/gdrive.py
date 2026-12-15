"""Google Drive connector."""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, Mapping, Optional

from ..config import ConfigError, connector_settings, resolve_secret
from ..core import (
    MAX_EVIDENCE_BYTES,
    MAX_TITLE_LENGTH,
    Document,
    Probe,
    SkipReason,
    sanitize_title,
    stable_title,
)

_HOSTS = ("docs.google.com", "drive.google.com")

#: The URL shapes a pasted Drive link arrives in. Keep this in sync with
#: ``_EXPORT``: ``drawings`` is listed because an export path exists for it,
#: and ``forms`` is not because no export path exists for Forms, so their
#: links stay unclaimed and report UNSUPPORTED_LINK. Add a pattern only
#: alongside a matching ``_EXPORT`` entry.
#:
#: A browser signed in to more than one Google account adds ``u/<n>/`` to the
#: links it copies (``/drive/u/0/folders/<id>``). The number says which account
#: the person copying the link was using, not anything about the file, so it is
#: skipped.
_ACCOUNT = r"(?:u/\d+/)?"
_ID_PATTERNS = (
    re.compile(
        r"/(?:document|spreadsheets|presentation|drawings|file)/" + _ACCOUNT + r"d/"
        r"([A-Za-z0-9_-]{10,})"
    ),
    re.compile(r"/drive/" + _ACCOUNT + r"folders/([A-Za-z0-9_-]{10,})"),
    re.compile(r"[?&]id=([A-Za-z0-9_-]{10,})"),
)
_FOLDER_PATTERN = re.compile(r"/drive/" + _ACCOUNT + r"folders/([A-Za-z0-9_-]{10,})")

_NATIVE_PREFIX = "application/vnd.google-apps."
_FOLDER_MIME = "application/vnd.google-apps.folder"

#: How each native type is exported. Values must land on an extension in
#: ``ALLOWED_EXTENSIONS``. HTML for documents preserves tables and structure
#: that plain text loses (same choice as Confluence export_view).
_EXPORT = {
    "application/vnd.google-apps.document": ("text/html", "html"),
    "application/vnd.google-apps.spreadsheet": ("text/csv", "csv"),
    "application/vnd.google-apps.presentation": ("application/pdf", "pdf"),
    "application/vnd.google-apps.drawing": ("application/pdf", "pdf"),
}

#: Binary mime -> evidence extension. Anything absent is rejected locally as
#: a disallowed type, before a download and a server-side refusal.
_BINARY_EXT = {
    "application/pdf": "pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": "docx",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
    "application/msword": "doc",
    "application/vnd.ms-excel": "xls",
    "text/plain": "txt",
    "text/csv": "csv",
    "text/html": "html",
    "text/markdown": "md",
    "application/json": "json",
    "application/xml": "xml",
    "text/xml": "xml",
    "image/png": "png",
    "image/jpeg": "jpg",
    "image/gif": "gif",
}

_FIELDS = (
    "id,name,mimeType,modifiedTime,version,headRevisionId,md5Checksum,size,"
    "owners(emailAddress),webViewLink,trashed"
)

#: Google's own export ceiling, independent of the evidence limit.
GOOGLE_EXPORT_LIMIT = 10 * 1024 * 1024

#: Pages of 1000 revisions to walk before giving up on finding the head.
#: Bounds a pathological history; hitting the bound falls back to the
#: version+modifiedTime identity rather than using a partial head.
_MAX_REVISION_PAGES = 20

#: Pages of a folder listing to walk before giving up. Sub-folders are
#: filtered locally, so a folder of thousands of sub-folders and few
#: documents would never hit the document cap; this bounds the paging.
_MAX_LISTING_PAGES = 20


def _as_int(value: Any) -> Optional[int]:
    """Parse a Drive numeric field, or None if absent or not a number.

    Drive documents `size` as a string. A bare `int()` on a malformed value
    would raise inside `fetch`, breaking its never-raise contract over a
    field that is only an optimisation.
    """
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def file_id(url: str) -> Optional[str]:
    for pattern in _ID_PATTERNS:
        m = pattern.search(url)
        if m:
            return m.group(1)
    return None


@dataclass(frozen=True)
class _Plan:
    """What one file would upload as, decided from its metadata alone.

    Shared by ``fetch`` and ``probe`` so the two cannot disagree on the
    title or the marker of the same file.
    """

    title: str
    ext: str
    export_mime: Optional[str]
    native: bool
    version: str


@dataclass(frozen=True)
class GoogleDriveSettings:
    """Settings for one Drive reader identity.

    ``key`` is a secret reference holding the service-account JSON, resolved
    through the same ``env:`` / ``secretsmanager:`` path as other credentials.
    """

    key_json: str
    timeout: float = 30.0
    include_folder_children: bool = True
    max_files_per_link: int = 25


class GoogleDriveConnector:
    """Resolves Google Drive links into evidence documents.

    Read-only by construction: the credential requests only the
    ``drive.readonly`` scope.
    """

    id = "gdrive"

    SCOPES = ("https://www.googleapis.com/auth/drive.readonly",)

    def __init__(self, settings: GoogleDriveSettings) -> None:
        self.s = settings
        self._drive = None  # built lazily so construction needs no network
        # Revision lookups are cached per file: `_version_key` and
        # `_version_of` both need the result.
        self._rev_cache: dict[str, Optional[str]] = {}

    # -- construction --------------------------------------------------------

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> "GoogleDriveConnector":
        if not cfg.get("key"):
            raise ConfigError(
                "connector 'gdrive' needs key (a secret reference holding the "
                "service-account JSON, e.g. env:GOOGLE_SA_KEY or "
                "secretsmanager:arn:...)"
            )
        raw = resolve_secret(str(cfg["key"]))
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as e:
            raise ConfigError(
                f"connector 'gdrive' key does not contain valid JSON: {e}"
            ) from e
        # A bare `123`, `"foo"` or `[]` all parse as JSON, and `.get` on them
        # raises AttributeError instead of a clean ConfigError.
        if not isinstance(parsed, dict):
            raise ConfigError(
                "connector 'gdrive' key must be a JSON object (a service-account "
                f"key), got {type(parsed).__name__}"
            )
        if parsed.get("type") != "service_account":
            raise ConfigError(
                "connector 'gdrive' key must be a service-account JSON key "
                f"(type=service_account), got type={parsed.get('type')!r}"
            )
        # connector_settings validates the remaining keys: a bare ValueError
        # from `float("fast")` would reach the caller as a traceback, since
        # only ConfigError is presented cleanly.
        return cls(
            GoogleDriveSettings(
                key_json=raw,
                **connector_settings("gdrive", cfg, spec=GoogleDriveSettings,
                                     consumed=("key",), reserved=("key_json",)),
            )
        )

    @property
    def drive(self) -> "_DriveClient":
        if self._drive is None:
            from google.auth.transport.requests import AuthorizedSession
            from google.oauth2 import service_account

            creds = service_account.Credentials.from_service_account_info(
                json.loads(self.s.key_json), scopes=list(self.SCOPES)
            )
            # AuthorizedSession is a requests.Session that adds the bearer token
            # and refreshes it when it expires. requests drops the Authorization
            # header when a redirect leaves the original host, so the token is
            # never sent to the download host Drive may redirect to. One session
            # is shared because the bridge fetches links one at a time.
            session = AuthorizedSession(creds, refresh_timeout=self.s.timeout)
            self._drive = _DriveClient(session, timeout=self.s.timeout)
        return self._drive

    @property
    def reader_address(self) -> str:
        """The address a customer shares documents with. Not a secret.

        Read by the live tests, which assert it matches the key and print it
        when reporting what the reader can see.
        """
        return json.loads(self.s.key_json).get("client_email", "")

    # -- protocol ------------------------------------------------------------

    def matches(self, url: str) -> bool:
        host = urllib.parse.urlsplit(url).netloc.lower()
        return any(host == h or host.endswith("." + h) for h in _HOSTS) and bool(
            file_id(url)
        )

    def fetch(self, url: str) -> Iterable[Document]:
        """Yield documents for a Drive link. Never raises."""
        fid = file_id(url)
        if not fid:
            yield self._skip(url, SkipReason.UNSUPPORTED_LINK)
            return

        is_folder_link = bool(_FOLDER_PATTERN.search(url))
        try:
            meta = self._meta(fid)
        except _Denied as e:
            yield self._skip(url, e.reason, detail=e.detail)
            return
        except Exception as e:  # noqa: BLE001 - fetch must not raise
            yield self._skip(url, SkipReason.FETCH_FAILED, detail=str(e)[:200])
            return

        if meta.get("trashed"):
            yield self._skip(meta.get("name") or url,
                             SkipReason.NOT_FOUND_OR_NO_ACCESS,
                             detail="file is in the trash")
            return

        # Everything past the metadata call is guarded too: `fetch` promises
        # never to raise, and a malformed field (non-numeric `size`, absent
        # `name`) would otherwise propagate out of the generator and abort
        # the run. One unreadable document must cost one skip, not the run.
        label = meta.get("name") or fid
        try:
            if meta.get("mimeType") == _FOLDER_MIME:
                if not (is_folder_link or self.s.include_folder_children):
                    yield self._skip(label, SkipReason.UNSUPPORTED_LINK,
                                     detail="folder links are not enabled")
                    return
                yield from self._children(meta)
                return
            yield self._document(meta)
        except _Denied as e:
            yield self._skip(label, e.reason, detail=e.detail)
        except Exception as e:  # noqa: BLE001 - fetch must not raise
            yield self._skip(label, SkipReason.FETCH_FAILED,
                             detail=f"malformed Drive response: {str(e)[:160]}")

    def probe(self, url: str) -> Optional[list[Probe]]:
        """The stable title and marker of the file a link names, from metadata.

        One ``files.get`` plus, for a native format, the revisions lookup its
        marker needs; never a download or an export. Folder links return
        None: their listing would need the same paging and cap handling as
        ``fetch``, so the bridge fetches them instead.

        None also covers every case where the outcome is a skip or is not
        certain (an error, trash, a disallowed type, a declared size over the
        limit), so the bridge fetches and reports it. Never raises.
        """
        try:
            fid = file_id(url)
            if not fid or _FOLDER_PATTERN.search(url):
                return None
            meta = self._meta(fid)
            if meta.get("trashed") or meta.get("mimeType") == _FOLDER_MIME:
                return None
            plan = self._plan(meta)
        except Exception:  # noqa: BLE001 - probe must not raise
            return None
        name = meta.get("name") or meta.get("id") or "(unnamed)"
        return [Probe(title=plan.title, marker=plan.version,
                      legacy=self._title(name, plan.ext, plan.version))]

    # -- internals -----------------------------------------------------------

    def _meta(self, fid: str) -> dict:
        try:
            return self.drive.files().get(
                # Without supportsAllDrives, a Shared Drive file is simply
                # not found and surfaces as NOT_FOUND_OR_NO_ACCESS.
                fileId=fid, fields=_FIELDS, supportsAllDrives=True).execute()
        except DriveHttpError as e:
            raise _translate(e, during="metadata") from e

    def _children(self, folder: dict) -> Iterator[Document]:
        """Fan out one folder level.

        Drive only returns files already shared with the reader, so this
        widens convenience, not access.
        """
        label = folder.get("name") or folder["id"]
        cap = self.s.max_files_per_link
        # Drive caps a single page at 100 regardless of pageSize, so paging is
        # required for a configured cap above 100; otherwise the remainder is
        # silently dropped.
        #
        # The cap counts documents, not listing entries. Sub-folders are never
        # fetched (one level only), so letting them consume the cap would
        # fetch one policy from a folder of 24 sub-folders and 10 policies
        # while announcing truncation.
        files: list[dict] = []
        token: Optional[str] = None
        partial = ""
        exhausted = False
        try:
            for _ in range(_MAX_LISTING_PAGES):
                resp = self.drive.files().list(
                    q=f"'{folder['id']}' in parents and trashed = false",
                    fields=f"nextPageToken,files({_FIELDS})",
                    # Always a full page: sub-folders are filtered locally,
                    # so asking for only the shortfall would under-fetch.
                    pageSize=100,
                    pageToken=token,
                    supportsAllDrives=True,
                    includeItemsFromAllDrives=True,
                ).execute()
                files.extend(f for f in (resp.get("files") or [])
                             if f.get("mimeType") != _FOLDER_MIME)
                token = resp.get("nextPageToken")
                if not token:
                    exhausted = True
                    break
                if len(files) > cap:
                    break  # one past the cap is enough to prove there is more
        except DriveHttpError as e:
            d = _translate(e, during="listing")
            if not files:
                yield self._skip(label, d.reason, detail=d.detail)
                return
            # Some pages arrived before the failure. Yield those, but
            # record that the listing is incomplete rather than report a
            # partial folder as complete.
            partial = d.detail

        if len(files) > cap:
            # Only claimed when documents were actually seen beyond the cap,
            # never inferred from a leftover page token; the remaining pages
            # might hold none.
            yield self._skip(
                label, SkipReason.FETCH_FAILED,
                detail=f"folder holds more than max_files_per_link ({cap}) "
                       f"documents; the rest were not read. Raise the cap to "
                       f"include them")
        elif token and not exhausted and not partial:
            # Stopped with pages unread; whether any hold documents is
            # unknown, so no count is claimed.
            yield self._skip(
                label, SkipReason.FETCH_FAILED,
                detail=f"folder listing was not read to the end after "
                       f"{_MAX_LISTING_PAGES} pages, so some documents may be "
                       f"missing from this run")

        if partial:
            yield self._skip(
                label, SkipReason.FETCH_FAILED,
                detail=f"folder listing is incomplete, so some documents may be "
                       f"missing from this run: {partial}")

        # Sub-folders were filtered out while paging (one level only), so
        # everything left is a candidate document and the cap applies cleanly.
        files = files[:cap]
        # `emitted` tracks whether any document was yielded. A folder holding
        # only sub-folders lists non-empty, so an empty-listing check alone
        # would let fetch yield nothing at all, which the bridge cannot act
        # on. Every path through fetch must produce at least one Document.
        emitted = False
        for f in files:
            emitted = True
            try:
                yield self._document(f)
            except Exception as e:  # noqa: BLE001
                # Guarded per child: `fetch`'s outer handler would stop the
                # fan-out at the first bad entry, losing the rest of the
                # folder to one malformed response.
                yield self._skip(
                    f.get("name") or f.get("id") or "(unnamed)",
                    SkipReason.FETCH_FAILED,
                    detail=f"malformed Drive response: {str(e)[:160]}")

        if not emitted and not partial:
            # Covers both an empty listing and a listing of only sub-folders;
            # either way nothing usable was shared at this level. Suppressed
            # when a partial-listing skip already explained the emptiness.
            yield self._skip(
                label,
                SkipReason.NO_CONTENT,
                detail="folder contains no documents shared with the reader "
                       "at this level (a nested folder is not followed)")

    def _plan(self, meta: dict) -> _Plan:
        """Decide type, title and marker from metadata, or raise ``_Denied``
        with the skip a metadata-only check can already tell."""
        mime = meta.get("mimeType", "")
        native = mime.startswith(_NATIVE_PREFIX)
        # Falling back to the id keeps a malformed response reportable.
        name = meta.get("name") or meta.get("id") or "(unnamed)"

        if native:
            spec = _EXPORT.get(mime)
            if not spec:
                raise _Denied(SkipReason.DISALLOWED_TYPE,
                              f"no export path for {mime}")
            export_mime, ext = spec
        else:
            ext = _BINARY_EXT.get(mime.split(";")[0].strip())
            if not ext:
                raise _Denied(SkipReason.DISALLOWED_TYPE,
                              f"mime {mime} is not an evidence format")
            export_mime = None

        # Declared size is a cheap pre-check for uploaded files only. A native
        # format reports a size unrelated to its export (observed 2,800 bytes
        # declared, 11,768 exported), so gating on it would reject readable
        # documents in one direction and wave through oversized exports in
        # the other. The real bound is always re-applied to the fetched bytes.
        if not native:
            # An unparseable size means "no pre-check available", not "fail";
            # the real bound is re-applied to the fetched bytes either way.
            declared = _as_int(meta.get("size"))
            if declared is not None and declared > MAX_EVIDENCE_BYTES:
                raise _Denied(SkipReason.TOO_LARGE,
                              f"{declared} bytes declared")

        version = self._version_of(meta, native)
        # The file id, not the version, identifies the evidence item: the
        # title stays put across edits, and the version travels as the
        # marker.
        title = stable_title(self._stem(name), ext, f"gdrive:{meta['id']}")
        return _Plan(title=title, ext=ext, export_mime=export_mime,
                     native=native, version=version)

    def _document(self, meta: dict) -> Document:
        # Same fallback as `_plan`, for the skips raised past it.
        name = meta.get("name") or meta.get("id") or "(unnamed)"
        try:
            plan = self._plan(meta)
        except _Denied as e:
            return self._skip(name, e.reason, detail=e.detail)
        mime = meta.get("mimeType", "")
        ext, export_mime, native, version = (
            plan.ext, plan.export_mime, plan.native, plan.version)

        try:
            data = self._bytes(meta["id"], export_mime)
        except _Denied as e:
            return self._skip(name, e.reason, detail=e.detail)
        except Exception as e:  # noqa: BLE001
            return self._skip(name, SkipReason.FETCH_FAILED,
                              detail=str(e)[:200])

        if not data:
            return self._skip(name, SkipReason.NO_CONTENT)
        if len(data) > MAX_EVIDENCE_BYTES:
            return self._skip(name, SkipReason.TOO_LARGE,
                              detail=f"{len(data)} bytes fetched")

        return Document(
            name=plan.title,
            mime=export_mime or mime,
            content=data,
            key=f"gdrive:{meta['id']}",
            marker=version,
            legacy_name=self._title(name, ext, version),
            provenance={
                "source": "gdrive",
                "fileId": meta["id"],
                "sourceMime": mime,
                "version": version,
                "versionKey": self._version_key(meta, native),
                "modifiedTime": meta.get("modifiedTime"),
                "owner": (meta.get("owners") or [{}])[0].get("emailAddress"),
                "webViewLink": meta.get("webViewLink"),
                "exportedAs": export_mime,
            },
        )

    def _version_of(self, meta: dict, native: bool) -> str:
        """Pick the strongest version identity the file offers.

        Uploaded files carry ``md5Checksum``, a content hash. Native formats
        return no checksum and no ``headRevisionId``, so their identity comes
        from the revisions collection, whose latest id advances on a content
        edit.

        ``version`` is the last resort: it increments on any change including
        a rename or a permission change, so using it first would mint a fresh
        evidence version for unchanged content. The fallback order accepts an
        extra version for unchanged content rather than one version covering
        two different revisions.
        """
        if not native:
            # Content hash first: two uploads of identical bytes should share
            # an evidence id.
            return (meta.get("md5Checksum") or meta.get("headRevisionId")
                    or str(meta.get("version") or "0"))
        # Native revision ids are per-file counters starting at "1", so the
        # file id is included to keep two different Docs from colliding; the
        # revision makes the identity advance on an edit.
        rev = self._head_revision(meta["id"])
        if rev:
            return f"{meta['id']}-{rev}"
        # No revisions collection (brand-new file, or the scope disallows
        # it). modifiedTime is paired with version so a same-counter,
        # later-edit case still differs.
        return (f"{meta['id']}-{meta.get('version') or '0'}"
                f"@{meta.get('modifiedTime') or ''}")

    def _version_key(self, meta: dict, native: bool) -> str:
        if not native:
            if meta.get("md5Checksum"):
                return "md5Checksum"
            return "headRevisionId" if meta.get("headRevisionId") else "version"
        return "revisionId" if self._head_revision(meta["id"]) else "version+modifiedTime"

    def _head_revision(self, fid: str) -> Optional[str]:
        """Latest revision id, or None if the collection is unavailable.

        Never raises: an unreadable revisions collection degrades to the
        fallback rather than failing a document whose content may be readable.
        """
        if fid in self._rev_cache:
            return self._rev_cache[fid]
        rev = None
        try:
            # Drive returns revisions oldest-first with no `orderBy`, so the
            # head is the last entry of the last page. Reading only the first
            # page would freeze the version once the history outgrows one
            # page: an edited Doc would keep its evidence id and be treated
            # as unchanged while citing stale content.
            token: Optional[str] = None
            for _ in range(_MAX_REVISION_PAGES):
                resp = self.drive.revisions().list(
                    fileId=fid,
                    fields="nextPageToken,revisions(id)",
                    pageSize=1000,
                    pageToken=token,
                ).execute()
                revs = resp.get("revisions") or []
                if revs:
                    rev = revs[-1].get("id")
                token = resp.get("nextPageToken")
                if not token:
                    break
            else:
                # Ran out of pages without reaching the end; the head is
                # unknown.
                rev = None
            if token:
                rev = None
        except Exception:  # noqa: BLE001 - degrade, never fail the fetch
            # Discard any partial result: a head from page 1 of 3 is the
            # frozen-version bug, while the version+modifiedTime fallback at
            # least advances on an edit.
            rev = None
        self._rev_cache[fid] = rev
        return rev

    def _bytes(self, fid: str, export_mime: Optional[str]) -> bytes:
        try:
            if export_mime:
                # export does not take supportsAllDrives in Drive v3; only the
                # metadata and download methods declare it.
                return self.drive.files().export(
                    fileId=fid, mimeType=export_mime
                ).execute()
            # supportsAllDrives must be set here too, not only on
            # _meta/_children, or a Shared Drive file resolves in the
            # metadata call and then 404s on the byte download.
            return self.drive.files().get_media(
                fileId=fid, supportsAllDrives=True
            ).execute()
        except DriveHttpError as e:
            raise _translate(
                e, during="export" if export_mime else "download") from e

    @staticmethod
    def _stem(raw: str) -> str:
        """The Drive filename without its own extension.

        `raw` already carries an extension; left on, the title reads
        `Policy.pdf-….pdf`. A dotted name without one (`v3.6 Policy`) is
        left alone.
        """
        if "." in raw:
            head, _, tail = raw.rpartition(".")
            if head and len(tail) <= 5 and tail.isalnum():
                return head
        return raw

    @staticmethod
    def _title(raw: str, ext: str, version: str) -> str:
        """Compose the earlier version-suffixed evidence title.

        Kept only to produce ``Document.legacy_name``: the bridge uses it to
        find the item a document was filed under before titles became stable
        (``stable_title``), and moves its control links once. New evidence is
        never titled with it.

        The suffix makes a re-run on unchanged content a no-op, so the stem
        must be bounded before ``sanitize_title`` truncates; otherwise two
        versions of a long-named document truncate to the same evidence id
        and their content is mixed under one title.

        The version is hashed, not truncated: Drive ``headRevisionId``
        values within one Drive share a long common prefix, so a prefix
        would collapse distinct revisions to one suffix and an edited
        document would keep its evidence id. A digest of the whole value distinguishes any two
        revisions at a fixed length.
        """
        digest = hashlib.sha256(version.encode()).hexdigest()[:12] if version else "0"
        suffix = f"-v{digest}"
        # `raw` is the Drive filename and already carries its own extension.
        # Strip it, or the title reads `Policy.pdf-v….pdf`.
        stem = GoogleDriveConnector._stem(raw)
        # Leave room for the suffix, the dot and the extension: sanitize_title
        # caps the whole title, so the stem is what has to give.
        budget = MAX_TITLE_LENGTH - len(suffix) - len(ext) - 1
        stem = stem[:budget] if budget > 0 else stem[:1]
        return sanitize_title(f"{stem}{suffix}", ext)

    @staticmethod
    def _skip(name: str, reason: SkipReason, detail: str = "") -> Document:
        return Document(
            name=name or "(unnamed)",
            mime="application/octet-stream",
            skip=reason,
            provenance={"source": "gdrive", "detail": detail} if detail
            else {"source": "gdrive"},
        )


DRIVE_API = "https://www.googleapis.com/drive/v3"

#: How much of an error body to keep. Enough for Google's JSON error with its
#: machine-readable reasons; an HTML error page is cut off.
_ERROR_BODY_CAP = 64 * 1024


class DriveHttpError(Exception):
    """Drive answered with an HTTP error status.

    ``status_code`` and ``content`` (the start of the body) are what
    ``_translate`` reads to choose a skip reason.
    """

    def __init__(self, status_code: int, content: bytes = b"", url: str = "") -> None:
        super().__init__(f"Drive returned HTTP {status_code} for {url}")
        self.status_code = status_code
        self.content = content


class _DriveRequest:
    """One prepared Drive v3 GET. Nothing is sent until ``execute()``."""

    def __init__(self, client: "_DriveClient", path: str, params: Mapping[str, Any],
                 binary: bool = False) -> None:
        self._client = client
        self._path = path
        self._params = params
        self._binary = binary

    def execute(self) -> Any:
        return self._client.get(self._path, self._params, self._binary)


class _DriveFiles:
    def __init__(self, client: "_DriveClient") -> None:
        self._c = client

    def get(self, fileId: str, **params: Any) -> _DriveRequest:
        return _DriveRequest(self._c, f"/files/{_quote(fileId)}", params)

    def list(self, **params: Any) -> _DriveRequest:
        return _DriveRequest(self._c, "/files", params)

    def export(self, fileId: str, mimeType: str) -> _DriveRequest:
        return _DriveRequest(self._c, f"/files/{_quote(fileId)}/export",
                             {"mimeType": mimeType}, binary=True)

    def get_media(self, fileId: str, **params: Any) -> _DriveRequest:
        return _DriveRequest(self._c, f"/files/{_quote(fileId)}",
                             {**params, "alt": "media"}, binary=True)


class _DriveRevisions:
    def __init__(self, client: "_DriveClient") -> None:
        self._c = client

    def list(self, fileId: str, **params: Any) -> _DriveRequest:
        return _DriveRequest(self._c, f"/files/{_quote(fileId)}/revisions", params)


class _DriveClient:
    """The few Drive v3 REST calls this connector makes, over one session.

    Calls read like the Google client library's (``files().get(...).execute()``)
    and take the same parameter names, which are Drive's query parameters.
    """

    def __init__(self, session: Any, timeout: float) -> None:
        self.session = session
        self.timeout = timeout

    def files(self) -> _DriveFiles:
        return _DriveFiles(self)

    def revisions(self) -> _DriveRevisions:
        return _DriveRevisions(self)

    def get(self, path: str, params: Mapping[str, Any], binary: bool) -> Any:
        url = DRIVE_API + path
        resp = self.session.get(url, params=_query(params), timeout=self.timeout,
                                stream=True)
        try:
            if resp.status_code >= 400:
                raise DriveHttpError(resp.status_code,
                                     _read(resp, _ERROR_BODY_CAP), url)
            if binary:
                # Read one byte past the evidence limit at most. The caller sees
                # the extra byte and skips the document as too large, without
                # holding an oversized file in memory.
                return _read(resp, MAX_EVIDENCE_BYTES + 1)
            return json.loads(_read(resp, MAX_EVIDENCE_BYTES))
        finally:
            resp.close()


def _quote(file_id: str) -> str:
    return urllib.parse.quote(file_id, safe="")


def _query(params: Mapping[str, Any]) -> dict:
    """Drive query parameters: None dropped, booleans as ``true``/``false``."""
    out = {}
    for k, v in params.items():
        if v is None:
            continue
        out[k] = ("true" if v else "false") if isinstance(v, bool) else v
    return out


def _read(resp: Any, cap: int) -> bytes:
    """At most ``cap`` bytes of a streamed response body."""
    chunks: list[bytes] = []
    size = 0
    for chunk in resp.iter_content(chunk_size=64 * 1024):
        chunks.append(chunk)
        size += len(chunk)
        if size >= cap:
            break
    return b"".join(chunks)[:cap]


class _Denied(Exception):
    """An HTTP outcome already mapped to a customer-readable skip reason."""

    def __init__(self, reason: SkipReason, detail: str = "") -> None:
        super().__init__(detail or reason.value)
        self.reason = reason
        self.detail = detail


def _norm(reason: str) -> str:
    """Normalise a reason for comparison.

    Google's spelling is inconsistent: the published error table lists
    ``downloadRestrictedForRevision`` while the sample body for the same
    error spells it ``download_restricted_for_revision``. A literal match
    would work on some responses and silently miss others.
    """
    return reason.replace("_", "").lower()


def _norms(*reasons: str) -> frozenset[str]:
    return frozenset(_norm(r) for r in reasons)


#: Throttling reasons from Google's published ``usageLimits`` table. Drive
#: reports them as 403 as well as 429; they must not be reported as a
#: download restriction, since they clear on retry.
_THROTTLE = _norms(
    "rateLimitExceeded",
    "userRateLimitExceeded",
    "dailyLimitExceeded",
    "sharingRateLimitExceeded",
)

#: An administrator or a policy refused this (loosely, "DLP").
#: ``domainPolicy`` is the documented reason.
_POLICY = _norms("domainPolicy", "downloadRestrictedForRevision")

#: Wrong operation for this file's type (a native format needs
#: ``files.export``, not ``get_media``). This is a bug in this connector,
#: not a sharing problem, so it must not be reported as a sharing restriction.
_WRONG_OPERATION = _norms("fileNotDownloadable", "fileNotExportable")

#: The grant itself is insufficient, as opposed to the download being blocked.
_PERMISSION = _norms("insufficientFilePermissions", "appNotAuthorizedToFile")

#: Google's 10 MB export ceiling. This reason is absent from Google's
#: published 403 table, so it is matched opportunistically to improve the
#: wording; an unmatched 403 still falls through to a usable skip.
_EXPORT_TOO_BIG = _norms("exportSizeLimitExceeded")

#: Google flagged the file itself. Also absent from the published table.
_ABUSIVE = _norms("cannotDownloadAbusiveFile")


def _reasons(err: Any) -> frozenset[str]:
    """Google's machine-readable error reasons, normalised, if the body has any.

    Best-effort: Drive can answer with an HTML error page, and a parse
    failure must degrade to an empty set so the status-only path still
    produces a usable skip.
    """
    raw = getattr(err, "content", None)
    if not raw:
        return frozenset()
    try:
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8", "replace")
        body = json.loads(raw).get("error")
    except (ValueError, TypeError, AttributeError):
        return frozenset()
    if not isinstance(body, dict):
        return frozenset()
    found = {
        str(e.get("reason", ""))
        for e in (body.get("errors") or [])
        if isinstance(e, dict)
    }
    if isinstance(body.get("status"), str):
        found.add(body["status"])
    return frozenset(_norm(r) for r in found if r)


def _translate(err: Any, *, during: str = "download") -> _Denied:
    """Map a Drive HTTP error onto the shared skip vocabulary.

    ``during`` names the operation that failed: ``metadata``, ``listing``,
    ``download`` or ``export``. The same status means different things at
    different stages, so the wording depends on it.
    """
    status = getattr(err, "status_code", None) or getattr(
        getattr(err, "resp", None), "status", 0
    )
    if status == 404:
        return _Denied(
            SkipReason.NOT_FOUND_OR_NO_ACCESS,
            "Drive returns 404 for both a missing file and one not shared "
            "with the reader; it does not distinguish them",
        )
    reasons = _reasons(err)

    # Throttling arrives as both 403 and 429 depending on the quota, so the
    # check spans them rather than living inside the 403 branch.
    if status == 429 or (status == 403 and reasons & _THROTTLE):
        return _Denied(
            SkipReason.FETCH_FAILED,
            f"{status} rate limit — Drive reports throttling as 403 as well as "
            "429. This is transient and the link is worth retrying; it is not "
            "an access or policy problem",
        )

    if status == 403:
        # A Drive 403 is heavily overloaded; only the machine-readable reason
        # separates the cases.
        if reasons & _EXPORT_TOO_BIG:
            mb = GOOGLE_EXPORT_LIMIT // (1024 * 1024)
            return _Denied(
                SkipReason.TOO_LARGE,
                f"Google caps a native-format export at {mb} MB, independently "
                "of the evidence size limit. The same content uploaded as a PDF "
                "is downloaded directly and is not subject to this cap",
            )
        if reasons & _WRONG_OPERATION:
            # A bug in this connector: a native format was fetched with get_media, or export
            # was called on something unexportable.
            return _Denied(
                SkipReason.FETCH_FAILED,
                "403 — Drive refused this operation for this file type "
                "(a native format needs files.export, not a direct download). "
                "This is a client-side problem, not a sharing or policy restriction",
            )
        if reasons & _PERMISSION:
            return _Denied(
                SkipReason.NOT_FOUND_OR_NO_ACCESS,
                "403 — the reader's grant on this file is insufficient. Unlike "
                "the usual 404 this confirms the file exists, so re-sharing it "
                "with the reader is the fix",
            )
        if reasons & _ABUSIVE:
            return _Denied(
                SkipReason.FETCH_FAILED,
                "403 — Google flagged this file as malware or spam and refuses "
                "to serve it. The reader's access is not the problem",
            )
        if reasons & _POLICY or during in ("download", "export"):
            return _Denied(
                SkipReason.FETCH_FAILED,
                "403 — visible but not downloadable, typically an admin domain "
                "policy or DLP rule on external sharing rather than a missing "
                "grant",
            )
        return _Denied(
            SkipReason.FETCH_FAILED,
            f"403 reading {during} — the reader is refused this operation on a "
            "file it can otherwise see, which is a permission scope or policy "
            "restriction rather than a download block",
        )
    if status == 401:
        return _Denied(SkipReason.FETCH_FAILED,
                       "401 — the reader credential was rejected or revoked")
    if status and status >= 500:
        return _Denied(SkipReason.FETCH_FAILED, f"Drive returned {status}")
    return _Denied(SkipReason.FETCH_FAILED, str(err)[:200])
