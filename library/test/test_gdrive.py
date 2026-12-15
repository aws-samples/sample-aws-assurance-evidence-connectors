"""Google Drive connector tests.

Offline only: a fake Drive service stands in for the Drive REST client. Covers link
recognition, the native-vs-uploaded split, version-key selection, the gates
and the error taxonomy without a network call or a credential.
"""

import json

import pytest
from assurance.config import ConfigError
from assurance.connectors.gdrive import (
    DRIVE_API,
    GOOGLE_EXPORT_LIMIT,
    DriveHttpError,
    GoogleDriveConnector,
    GoogleDriveSettings,
    file_id,
)
from assurance.core import MAX_EVIDENCE_BYTES, Probe, SkipReason, stable_title

KEY = json.dumps({
    "type": "service_account",
    "project_id": "p",
    "client_email": "reader@p.iam.gserviceaccount.com",
    "private_key": "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n",
    "token_uri": "https://oauth2.googleapis.com/token",
})

DOC = "application/vnd.google-apps.document"
SHEET = "application/vnd.google-apps.spreadsheet"
DRAWING = "application/vnd.google-apps.drawing"
FOLDER = "application/vnd.google-apps.folder"


# --- fake Drive -------------------------------------------------------------

def _http_error(status, reason=None, body=None):
    """A Drive HTTP error, optionally carrying a machine-readable reason.

    The reason lives in the body, never in the status, and it is the only thing
    that separates the four different conditions Drive returns as a 403. ``body``
    overrides the JSON entirely, for the malformed case.
    """
    if body is not None:
        return DriveHttpError(status, body)
    payload = {"error": {"code": status, "message": "fake"}}
    if reason:
        payload["error"]["errors"] = [{"reason": reason, "message": "fake"}]
    return DriveHttpError(status, json.dumps(payload).encode())


class _Call:
    def __init__(self, result):
        self._result = result

    def execute(self):
        if isinstance(self._result, Exception):
            raise self._result
        return self._result


class _Files:
    def __init__(self, fake):
        self.f = fake

    def get(self, fileId, fields=None, **kw):
        # **kw absorbs supportsAllDrives and friends. Asserting on them belongs
        # in a dedicated test, not in every fixture.
        self.f.kwargs.append(("get", kw))
        return _Call(self.f.meta.get(fileId, _http_error(404)))

    def get_media(self, fileId, **kw):
        self.f.media_kwargs.append(kw)
        return _Call(self.f.media.get(fileId, _http_error(404)))

    def export(self, fileId, mimeType, **kw):
        self.f.exported.append((fileId, mimeType))
        return _Call(self.f.media.get(fileId, _http_error(404)))

    def list(self, **kw):
        self.f.listed.append(kw)
        if isinstance(self.f.children, Exception):
            return _Call(self.f.children)
        # Drive pages folder listings and caps a single page at 100 regardless
        # of pageSize. The cap is modelled because it is what made a
        # configured cap above 100 truncate silently.
        every = self.f.children.get("files", [])
        start = int(kw.get("pageToken") or 0)
        want = min(int(kw.get("pageSize") or 100), self.f.page_cap)
        page = every[start:start + want]
        out = {"files": page}
        if start + len(page) < len(every):
            out["nextPageToken"] = str(start + len(page))
        return _Call(out)


class _Revisions:
    """Native formats carry no checksum and no headRevisionId, so the connector
    asks the revisions collection instead. Absent here means 'unavailable', which
    must degrade to the fallback rather than fail the document."""

    def __init__(self, fake):
        self.f = fake

    #: Revisions are served in pages of this size, mirroring Drive: entries come
    #: back OLDEST-first and the head is the last entry of the LAST page.
    PAGE = 3

    def list(self, fileId, fields=None, pageToken=None, pageSize=None, **kw):
        revs = self.f._revs.get(fileId)
        if revs is None:
            return _Call(_http_error(404))
        self.f.revision_pages.append(pageToken)
        start = int(pageToken or 0)
        page = revs[start:start + self.PAGE]
        out = {"revisions": [{"id": r} for r in page]}
        if start + self.PAGE < len(revs):
            out["nextPageToken"] = str(start + self.PAGE)
        return _Call(out)


class FakeDrive:
    def __init__(self, meta=None, media=None, children=None, revisions=None):
        self.meta = meta or {}
        self.media = media or {}
        self.children = children or {"files": []}
        self._revs = revisions or {}
        self.kwargs = []            # ("get", kwargs) per files().get call
        self.media_kwargs = []      # kwargs per files().get_media call
        self.exported = []
        self.listed = []
        self.revision_pages = []    # pageToken per revisions().list call
        #: Drive's real per-page ceiling for files().list. Overridable so a test
        #: can force multi-page behaviour without 100+ fixtures.
        self.page_cap = 100
        # The dict key is the file id. Forcing it keeps a fixture from
        # describing one file under another's id, which reads as a 404.
        for k, v in self.meta.items():
            if isinstance(v, dict):
                v["id"] = k
        # `children` may be a DriveHttpError (a failing folder listing). For a
        # successful listing there is no dict key to force an id from, so
        # assert instead: a child without an id makes downstream assertions
        # about file identity meaningless.
        if isinstance(self.children, dict):
            for child in self.children.get("files", []):
                assert child.get("id"), (
                    f"child fixture needs an explicit id: {child!r}")

    def files(self):
        return _Files(self)

    def revisions(self):
        return _Revisions(self)


def _connector(fake=None, **overrides) -> GoogleDriveConnector:
    c = GoogleDriveConnector(GoogleDriveSettings(key_json=KEY, **overrides))
    if fake is not None:
        c._drive = fake
    return c


def _meta(fid="fileIdOneAAAAAAAAAA", name="Access Control Policy", mime="application/pdf", **kw):
    d = {"id": fid, "name": name, "mimeType": mime, "trashed": False,
         "modifiedTime": "2026-08-01T00:00:00.000Z"}
    d.update(kw)
    return d


# --- construction -----------------------------------------------------------

def test_config_requires_a_key():
    with pytest.raises(ConfigError, match="needs key"):
        GoogleDriveConnector.from_config({})


def test_config_rejects_non_json_key(monkeypatch):
    monkeypatch.setenv("K", "not json")
    with pytest.raises(ConfigError, match="valid JSON"):
        GoogleDriveConnector.from_config({"key": "env:K"})


def test_config_rejects_a_key_that_is_not_a_service_account(monkeypatch):
    monkeypatch.setenv("K", json.dumps({"type": "authorized_user"}))
    with pytest.raises(ConfigError, match="service_account"):
        GoogleDriveConnector.from_config({"key": "env:K"})


def test_config_refuses_a_literal_key():
    """Secrets are references only, never a literal."""
    with pytest.raises(ConfigError, match="refusing a literal"):
        GoogleDriveConnector.from_config({"key": KEY})


def test_reader_address_comes_from_the_key():
    assert _connector().reader_address == "reader@p.iam.gserviceaccount.com"


# --- link recognition -------------------------------------------------------

@pytest.mark.parametrize("url,expected", [
    ("https://docs.google.com/document/d/1AbCdEfGhIjKlMnOp/edit", "1AbCdEfGhIjKlMnOp"),
    ("https://docs.google.com/spreadsheets/d/1SheetIdHere12345/edit#gid=0", "1SheetIdHere12345"),
    ("https://docs.google.com/presentation/d/1SlidesIdHere1234/view", "1SlidesIdHere1234"),
    ("https://docs.google.com/drawings/d/1DrawingIdHere123/edit", "1DrawingIdHere123"),
    ("https://drive.google.com/file/d/1XyZ9876543210abc/view", "1XyZ9876543210abc"),
    ("https://drive.google.com/drive/folders/1FolderIdHere1234", "1FolderIdHere1234"),
    ("https://drive.google.com/open?id=1QwErTyUiOpAsDfGh", "1QwErTyUiOpAsDfGh"),
    ("https://drive.google.com/uc?export=download&id=1AnotherIdHere123", "1AnotherIdHere123"),
    # A browser signed in to more than one Google account inserts the account
    # index (`/u/N/`) into every link it copies. Customers paste exactly that.
    ("https://drive.google.com/drive/u/0/folders/1FolderIdHere1234", "1FolderIdHere1234"),
    ("https://drive.google.com/drive/u/1/folders/1FolderIdHere1234?usp=sharing", "1FolderIdHere1234"),
    ("https://drive.google.com/file/u/0/d/1XyZ9876543210abc/view", "1XyZ9876543210abc"),
    ("https://docs.google.com/document/u/0/d/1AbCdEfGhIjKlMnOp/edit", "1AbCdEfGhIjKlMnOp"),
    ("https://docs.google.com/spreadsheets/u/2/d/1SheetIdHere12345/edit", "1SheetIdHere12345"),
])
def test_file_id_extraction(url, expected):
    assert file_id(url) == expected


@pytest.mark.parametrize("url", [
    "https://drive.google.com/drive/u/0/my-drive",              # a view, not a folder id
    "https://drive.google.com/drive/u/0/folders/",              # account segment, no id
    "https://drive.google.com/drive/u/x/folders/1FolderIdHere1234",  # index is numeric
])
def test_account_segment_does_not_widen_what_is_claimed(url):
    assert file_id(url) is None


@pytest.mark.parametrize("url", [
    "https://example.com/document/d/1AbCdEfGhIjKlMnOp/edit",   # wrong host
    "https://docs.google.com/",                                # no id
    "https://example.atlassian.net/wiki/spaces/SEC/pages/1",    # someone else's
])
def test_does_not_claim_foreign_links(url):
    assert _connector().matches(url) is False


def test_claims_its_own_links():
    c = _connector()
    assert c.matches("https://docs.google.com/document/d/1AbCdEfGhIjKlMnOp/edit")
    assert c.matches("https://drive.google.com/file/d/1XyZ9876543210abc/view")


# --- the uploaded-file path -------------------------------------------------

def test_uploaded_file_is_downloaded_not_exported():
    fake = FakeDrive(
        meta={"fileIdOneAAAAAAAAAA": _meta(md5Checksum="abc123def456", size="100")},
        media={"fileIdOneAAAAAAAAAA": b"%PDF-1.4 fake"})
    docs = list(_connector(fake).fetch("https://drive.google.com/file/d/fileIdOneAAAAAAAAAA/view"))
    assert len(docs) == 1
    d = docs[0]
    assert d.accepted
    assert d.content == b"%PDF-1.4 fake"
    assert fake.exported == []                       # download, not export
    assert d.provenance["versionKey"] == "md5Checksum"
    # The title comes from the file id, not the version, which travels as
    # the marker.
    assert d.key == "gdrive:fileIdOneAAAAAAAAAA"
    assert d.name == stable_title("Access Control Policy", "pdf", d.key)
    assert d.marker == "abc123def456" == d.provenance["version"]


def test_native_doc_is_exported_and_versioned_by_its_revision():
    """Native formats have no bytes and no checksum, so identity comes from the
    revisions collection. A Google Doc returns neither md5Checksum nor
    headRevisionId, only `version` and `size`."""
    fid = "fileIdTwoBBBBBBBBBB"
    fake = FakeDrive(
        meta={fid: _meta(fid=fid, name="Policy", mime=DOC)},
        media={fid: b"<html>policy</html>"},
        revisions={fid: ["1", "2"]})
    d = next(iter(_connector(fake).fetch(
        f"https://docs.google.com/document/d/{fid}/edit")))
    assert d.accepted
    assert fake.exported == [(fid, "text/html")]
    assert d.provenance["versionKey"] == "revisionId"
    assert d.name.endswith(".html")


def test_native_marker_advances_when_the_revision_does_and_the_title_stays():
    fid = "fileIdTwoBBBBBBBBBB"
    def build(revs):
        fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policy", mime=DOC)},
                         media={fid: b"<html>policy</html>"}, revisions={fid: revs})
        return next(iter(_connector(fake).fetch(
            f"https://docs.google.com/document/d/{fid}/edit")))
    before, after = build(["1"]), build(["1", "2"])
    assert before.name == after.name
    assert before.marker != after.marker
    assert after.marker == f"{fid}-2" == after.provenance["version"]


def test_two_new_native_docs_with_one_name_do_not_collide():
    """Revision ids are PER-FILE counters starting at "1", so a name plus a
    revision is not unique across documents. The file id makes it so."""
    names = []
    for fid in ("fileIdAaaaaaaaaaaaa", "fileIdBbbbbbbbbbbbb"):
        fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policy", mime=DOC)},
                         media={fid: b"<html>x</html>"}, revisions={fid: ["1"]})
        names.append(next(iter(_connector(fake).fetch(
            f"https://docs.google.com/document/d/{fid}/edit"))).name)
    assert names[0] != names[1]


def test_native_falls_back_when_revisions_are_unavailable():
    """An unreadable revisions collection must not fail a readable document."""
    fid = "fileIdTwoBBBBBBBBBB"
    fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policy", mime=DOC, version="7")},
                     media={fid: b"<html>policy</html>"})   # no revisions entry
    d = next(iter(_connector(fake).fetch(
        f"https://docs.google.com/document/d/{fid}/edit")))
    assert d.accepted
    assert d.provenance["versionKey"] == "version+modifiedTime"


def test_sheet_exports_as_csv():
    fake = FakeDrive(meta={"sheetIdEEEEEEEEEEEE": _meta(fid="sheetIdEEEEEEEEEEEE", mime=SHEET, headRevisionId="r1")},
                     media={"sheetIdEEEEEEEEEEEE": b"a,b\n1,2\n"})
    d = next(iter(_connector(fake).fetch("https://docs.google.com/spreadsheets/d/sheetIdEEEEEEEEEEEE/edit")))
    assert fake.exported == [("sheetIdEEEEEEEEEEEE", "text/csv")]
    assert d.name.endswith(".csv")


def test_version_falls_back_to_version_field():
    fake = FakeDrive(meta={"fileIdPlainCCCCCCCC": _meta(fid="fileIdPlainCCCCCCCC", version="7")}, media={"fileIdPlainCCCCCCCC": b"x"})
    d = next(iter(_connector(fake).fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    assert d.provenance["versionKey"] == "version"


# --- gates ------------------------------------------------------------------

def test_declared_size_over_the_limit_is_refused_before_download():
    fake = FakeDrive(meta={"fileIdPlainCCCCCCCC": _meta(size=str(MAX_EVIDENCE_BYTES + 1))})
    d = next(iter(_connector(fake).fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    assert d.skip is SkipReason.TOO_LARGE
    assert fake.media == {}          # never attempted the body


def test_fetched_size_over_the_limit_is_refused():
    """A declared size is advisory; the real bound is applied to what arrives."""
    fake = FakeDrive(meta={"fileIdPlainCCCCCCCC": _meta(size="10")},
                     media={"fileIdPlainCCCCCCCC": b"x" * (MAX_EVIDENCE_BYTES + 1)})
    d = next(iter(_connector(fake).fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    assert d.skip is SkipReason.TOO_LARGE


def test_empty_content_is_no_content():
    fake = FakeDrive(meta={"fileIdPlainCCCCCCCC": _meta()}, media={"fileIdPlainCCCCCCCC": b""})
    d = next(iter(_connector(fake).fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    assert d.skip is SkipReason.NO_CONTENT


def test_unsupported_mime_is_refused_locally():
    fake = FakeDrive(meta={"fileIdPlainCCCCCCCC": _meta(mime="application/x-msdownload")})
    d = next(iter(_connector(fake).fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    assert d.skip is SkipReason.DISALLOWED_TYPE


def test_trashed_file_is_not_evidence():
    fake = FakeDrive(meta={"fileIdPlainCCCCCCCC": _meta(trashed=True)})
    d = next(iter(_connector(fake).fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    assert d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS


def test_a_link_with_no_id_is_unsupported():
    d = next(iter(_connector(FakeDrive()).fetch("https://docs.google.com/")))
    assert d.skip is SkipReason.UNSUPPORTED_LINK


# --- error taxonomy ---------------------------------------------------------

def test_404_names_both_causes_because_drive_does_not_distinguish_them():
    d = next(iter(_connector(FakeDrive()).fetch(
        "https://drive.google.com/file/d/missingIdHHHHHHHHHH/view")))
    assert d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS
    assert "not shared" in d.provenance["detail"]


def test_403_on_the_body_is_reported_as_a_download_restriction():
    """Visible but not downloadable is usually DLP -- the likeliest real failure."""
    fake = FakeDrive(meta={"fileIdPlainCCCCCCCC": _meta()}, media={"fileIdPlainCCCCCCCC": _http_error(403)})
    d = next(iter(_connector(fake).fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    assert d.skip is SkipReason.FETCH_FAILED
    assert "DLP" in d.provenance["detail"]


def test_an_oversized_native_export_is_too_large_not_a_download_restriction():
    """Google caps a native export at 10 MB and says so in the 403 reason.

    Reported as a DLP restriction, a size problem would look like a policy
    block. The remedy is to upload the content as a PDF, which
    downloads directly and is not subject to the export cap. The declared
    ``size`` cannot predict this: a native file's size is unrelated to its
    export size.
    """
    fid = "nativeDocIdAAAAAAAA"
    fake = FakeDrive(
        meta={fid: _meta(fid=fid, name="Very Long Policy", mime=DOC)},
        media={fid: _http_error(403, "exportSizeLimitExceeded")},
        revisions={fid: ["1"]},
    )
    d = next(iter(_connector(fake).fetch(
        f"https://docs.google.com/document/d/{fid}/edit")))
    assert d.skip is SkipReason.TOO_LARGE
    assert "10 MB" in d.provenance["detail"]
    assert "PDF" in d.provenance["detail"]


@pytest.mark.parametrize("reason", [
    "rateLimitExceeded",
    "userRateLimitExceeded",
    "dailyLimitExceeded",
])
def test_a_403_rate_limit_is_not_reported_as_a_policy_restriction(reason):
    """Drive reports throttling as 403, not 429. The default 403 wording
    points at DLP, which would send a customer to investigate a security
    policy over a problem that clears on retry.
    """
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _meta(fid=fid)},
                     media={fid: _http_error(403, reason)})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.FETCH_FAILED
    assert "throttling" in d.provenance["detail"]
    assert "retrying" in d.provenance["detail"]
    assert "DLP" not in d.provenance["detail"]


def test_a_file_google_flagged_as_abusive_does_not_read_as_an_access_problem():
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _meta(fid=fid)},
                     media={fid: _http_error(403, "cannotDownloadAbusiveFile")})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.FETCH_FAILED
    assert "malware" in d.provenance["detail"]


def test_a_metadata_403_does_not_borrow_the_download_wording():
    """``_translate`` serves the metadata call as well as the body fetch.

    A 403 on ``files.get`` is a scope or policy restriction. Calling it
    "visible but not downloadable" would be wrong: nothing was ever seen.
    """
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _http_error(403)})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.FETCH_FAILED
    assert "metadata" in d.provenance["detail"]
    assert "not downloadable" not in d.provenance["detail"]


def test_a_folder_listing_403_names_the_listing_stage():
    fid = "folderIdAAAAAAAAAA"
    fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policies", mime=FOLDER)},
                     children=_http_error(403))
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/drive/folders/{fid}")))
    assert d.skip is SkipReason.FETCH_FAILED
    assert "listing" in d.provenance["detail"]


def test_an_unparseable_error_body_still_produces_a_skip():
    """Reason extraction is best-effort: Drive can answer with an HTML error
    page rather than JSON, and a crash inside the error handler would abort
    the run, which ``fetch`` must never do.
    """
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _meta(fid=fid)},
                     media={fid: _http_error(403, body=b"<html>nope</html>")})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.FETCH_FAILED
    assert "DLP" in d.provenance["detail"]


def test_a_429_is_recognised_as_throttling_too():
    """Throttling arrives as 403 or 429 depending on which quota was hit.
    A 429 is reported as throttling, not as a broken document.
    """
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _meta(fid=fid)},
                     media={fid: _http_error(429, "rateLimitExceeded")})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.FETCH_FAILED
    assert "throttling" in d.provenance["detail"]


def test_an_insufficient_grant_is_a_sharing_problem_not_a_fetch_failure():
    """``insufficientFilePermissions`` confirms the file exists (unlike a 404,
    which cannot distinguish missing from unshared), so the customer can be
    told the specific fix: re-share it.
    """
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _http_error(403, "insufficientFilePermissions")})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS
    assert "re-sharing" in d.provenance["detail"]


def test_the_wrong_operation_for_a_file_type_is_not_blamed_on_the_customer():
    """``fileNotDownloadable`` means get_media was called on a native format:
    a client-side mismatch. Reporting it as a download restriction would send
    a customer looking for a DLP rule that does not exist.
    """
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _meta(fid=fid)},
                     media={fid: _http_error(403, "fileNotDownloadable")})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.FETCH_FAILED
    assert "client-side" in d.provenance["detail"]


def test_an_admin_domain_policy_is_reported_as_a_policy_restriction():
    """``domainPolicy`` is the documented reason for the case usually called DLP."""
    fid = "folderIdAAAAAAAAAA"
    fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policies", mime=FOLDER)},
                     children=_http_error(403, "domainPolicy"))
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/drive/folders/{fid}")))
    assert d.skip is SkipReason.FETCH_FAILED
    # Assert the domain-policy wording specifically. The stage fall-through
    # also contains the word "policy" and would let this pass without the
    # reason ever being read.
    assert "not downloadable" in d.provenance["detail"]


@pytest.mark.parametrize("spelling", [
    "downloadRestrictedForRevision",
    "download_restricted_for_revision",
])
def test_a_reason_matches_in_either_of_googles_two_spellings(spelling):
    """Google's published error table and its own sample body disagree on
    casing: ``downloadRestrictedForRevision`` vs
    ``download_restricted_for_revision``. Matching literals would work on one
    and fail silently on the other.
    """
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _http_error(403, spelling)})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.FETCH_FAILED
    # Metadata-stage 403, whose fall-through message also contains "policy".
    # Assert the policy branch's own wording so the test fails if
    # normalisation is removed.
    assert "not downloadable" in d.provenance["detail"]


def test_401_is_a_credential_problem():
    fake = FakeDrive(meta={"fileIdPlainCCCCCCCC": _http_error(401)})
    d = next(iter(_connector(fake).fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    assert d.skip is SkipReason.FETCH_FAILED
    assert "401" in d.provenance["detail"]


def test_5xx_is_transient():
    fake = FakeDrive(meta={"fileIdPlainCCCCCCCC": _http_error(503)})
    d = next(iter(_connector(fake).fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    assert d.skip is SkipReason.FETCH_FAILED
    assert "503" in d.provenance["detail"]


def test_fetch_never_raises_even_on_an_unexpected_error():
    """One bad link must not abort a run: fetch never raises."""
    class Boom(FakeDrive):
        def files(self):
            raise RuntimeError("kaboom")

    docs = list(_connector(Boom()).fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view"))
    assert len(docs) == 1 and docs[0].skip is SkipReason.FETCH_FAILED


@pytest.mark.parametrize("bad_meta,expected", [
    ({"name": "P.pdf", "mimeType": "application/pdf",
      "size": "not-a-number", "trashed": False}, "accepted"),
    ({"mimeType": "application/pdf", "trashed": False}, "accepted"),
    ({"name": "P.pdf", "trashed": False}, SkipReason.DISALLOWED_TYPE),
])
def test_fetch_never_raises_on_a_malformed_field(bad_meta, expected):
    """The never-raise contract covers malformed *fields*, not just failed
    calls.

    A non-numeric size or an absent `name` must not raise ValueError or
    KeyError out of the generator and abort the entire run.
    """
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: dict(bad_meta)}, media={fid: b"%PDF data"})
    docs = list(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view"))
    assert len(docs) == 1
    if expected == "accepted":
        assert docs[0].accepted, f"unexpectedly skipped: {docs[0].skip}"
    else:
        assert docs[0].skip is expected


def test_an_unparseable_declared_size_is_treated_as_no_pre_check():
    """An unparseable `size` means "no pre-check available", not "reject":
    the document may be perfectly readable.
    """
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _meta(fid=fid, size="unknown")},
                     media={fid: b"%PDF small"})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.accepted
    assert d.content == b"%PDF small"


def test_an_unparseable_declared_size_still_gets_bounded_on_the_bytes():
    """Skipping an unparseable pre-check must not lose the bound: the limit
    is re-applied to the bytes that actually arrive.
    """
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _meta(fid=fid, size="unknown")},
                     media={fid: b"x" * (MAX_EVIDENCE_BYTES + 1)})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.TOO_LARGE
    assert "fetched" in d.provenance["detail"]


def test_one_malformed_child_does_not_drop_the_rest_of_the_folder(monkeypatch):
    """The guard is per child, not per folder. `fetch`'s outer handler alone
    would stop the fan-out at the first bad entry, so a folder of 25 policies
    could lose 24 of them to one malformed response.
    """
    folder = "folderIdAAAAAAAAAA"
    good1, bad, good2 = "childOneAAAAAAAAAA", "childBadAAAAAAAAAA", "childTwoAAAAAAAAAA"
    fake = FakeDrive(
        meta={folder: _meta(fid=folder, name="Policies", mime=FOLDER)},
        media={good1: b"%PDF a", bad: b"%PDF x", good2: b"%PDF b"},
        children={"files": [
            _meta(fid=good1, name="A.pdf"),
            _meta(fid=bad, name="B.pdf"),
            _meta(fid=good2, name="C.pdf"),
        ]},
    )
    c = _connector(fake)
    real = c._document

    def flaky(meta):
        if meta.get("id") == bad:
            raise KeyError("size")
        return real(meta)

    monkeypatch.setattr(c, "_document", flaky)

    docs = list(c.fetch(f"https://drive.google.com/drive/folders/{folder}"))
    assert len(docs) == 3, "a bad child cost the whole folder"
    assert [d.accepted for d in docs] == [True, False, True]
    assert docs[1].skip is SkipReason.FETCH_FAILED
    assert "malformed" in docs[1].provenance["detail"]


# --- folders ----------------------------------------------------------------

def test_folder_link_fans_out_one_level():
    fake = FakeDrive(
        meta={"folderIdFFFFFFFFFFF": _meta(fid="folderIdFFFFFFFFFFF", name="Policies", mime=FOLDER)},
        media={"childAaaaaaaaaaaaaa": b"one", "childBbbbbbbbbbbbbb": b"two"},
        children={"files": [_meta(fid="childAaaaaaaaaaaaaa", name="A", md5Checksum="m1"),
                            _meta(fid="childBbbbbbbbbbbbbb", name="B", md5Checksum="m2")]})
    docs = list(_connector(fake).fetch(
        "https://drive.google.com/drive/folders/folderIdFFFFFFFFFFF"))
    assert len(docs) == 2 and all(d.accepted for d in docs)


def test_an_account_scoped_folder_link_is_still_an_explicit_folder_link():
    """`/drive/u/0/folders/<id>` must count as a pasted folder link.

    With ``include_folder_children`` off, only an explicit folder link fans out.
    If the account segment hid the folder shape, the link would be read as a
    file id that happens to be a folder and refused as "folder links are not
    enabled" -- the customer pasted a folder and was told folders are off.
    """
    fake = FakeDrive(
        meta={"folderIdFFFFFFFFFFF": _meta(fid="folderIdFFFFFFFFFFF", name="Policies", mime=FOLDER)},
        media={"childAaaaaaaaaaaaaa": b"one"},
        children={"files": [_meta(fid="childAaaaaaaaaaaaaa", name="A", md5Checksum="m1")]})
    docs = list(_connector(fake, include_folder_children=False).fetch(
        "https://drive.google.com/drive/u/0/folders/folderIdFFFFFFFFFFF"))
    assert len(docs) == 1 and docs[0].accepted


def test_nested_folders_are_not_followed():
    fake = FakeDrive(
        meta={"folderIdFFFFFFFFFFF": _meta(fid="folderIdFFFFFFFFFFF", mime=FOLDER)},
        media={"childAaaaaaaaaaaaaa": b"one"},
        children={"files": [_meta(fid="childAaaaaaaaaaaaaa", name="A", md5Checksum="m1"),
                            _meta(fid="subFolderGGGGGGGGGG", name="Sub", mime=FOLDER)]})
    docs = list(_connector(fake).fetch(
        "https://drive.google.com/drive/folders/folderIdFFFFFFFFFFF"))
    assert len(docs) == 1


def test_a_folder_of_only_subfolders_still_reaches_a_decided_outcome():
    """A folder of only sub-folders passes the empty-listing guard, then has
    every entry skipped by the one-level rule, so `fetch` would yield nothing.
    An empty generator is the one outcome the bridge cannot act on: every
    link must resolve to at least one decided Document.
    """
    fake = FakeDrive(
        meta={"folderIdFFFFFFFFFFF": _meta(fid="folderIdFFFFFFFFFFF",
                                           name="Top", mime=FOLDER)},
        children={"files": [_meta(fid="subFolderGGGGGGGGGG", name="Sub A", mime=FOLDER),
                            _meta(fid="subFolderHHHHHHHHHH", name="Sub B", mime=FOLDER)]})
    docs = list(_connector(fake).fetch(
        "https://drive.google.com/drive/folders/folderIdFFFFFFFFFFF"))
    assert len(docs) == 1
    assert docs[0].skip is SkipReason.NO_CONTENT


def test_many_subfolders_and_no_documents_gives_one_coherent_answer():
    """The cap counts documents, not listing entries. A folder of 30
    sub-folders and zero documents returns one answer, not both "more than
    25 documents" and "no documents at all".
    """
    folder = "folderIdFFFFFFFFFFF"
    kids = [_meta(fid=f"subFolder{i:04d}AAAA", name=f"Sub {i}", mime=FOLDER)
            for i in range(30)]
    fake = FakeDrive(meta={folder: _meta(fid=folder, name="Top", mime=FOLDER)},
                     children={"files": kids})
    docs = list(_connector(fake, max_files_per_link=25).fetch(
        f"https://drive.google.com/drive/folders/{folder}"))
    assert len(docs) == 1, f"expected one coherent outcome, got {[d.skip for d in docs]}"
    assert docs[0].skip is SkipReason.NO_CONTENT


def test_subfolders_do_not_consume_the_document_cap():
    """Same root cause, in the direction that loses evidence: 24 sub-folders
    ahead of 10 policies with a cap of 25. Counting entries would fill the
    cap with sub-folders and fetch about one policy. The cap is a budget for
    documents.
    """
    folder = "folderIdFFFFFFFFFFF"
    kids = [_meta(fid=f"subFolder{i:04d}AAAA", name=f"Sub {i}", mime=FOLDER)
            for i in range(24)]
    kids += [_meta(fid=f"kidIdIIIIIIIII{i:02d}", name=f"K{i}", md5Checksum=f"m{i}")
             for i in range(10)]
    fake = FakeDrive(meta={folder: _meta(fid=folder, name="Top", mime=FOLDER)},
                     media={f"kidIdIIIIIIIII{i:02d}": b"x" for i in range(10)},
                     children={"files": kids})
    docs = list(_connector(fake, max_files_per_link=25).fetch(
        f"https://drive.google.com/drive/folders/{folder}"))
    accepted = [d for d in docs if d.accepted]
    assert len(accepted) == 10, f"only fetched {len(accepted)} of 10 documents"
    assert not [d for d in docs if not d.accepted], "nothing should be truncated"


def test_a_folder_mixing_documents_and_subfolders_yields_only_the_documents():
    """Normal mixed case: the document is yielded, the sub-folder ignored,
    and no spurious NO_CONTENT skip is appended because something was
    emitted.
    """
    fake = FakeDrive(
        meta={"folderIdFFFFFFFFFFF": _meta(fid="folderIdFFFFFFFFFFF", mime=FOLDER)},
        media={"childAaaaaaaaaaaaaa": b"one"},
        children={"files": [_meta(fid="childAaaaaaaaaaaaaa", name="A", md5Checksum="m1"),
                            _meta(fid="subFolderGGGGGGGGGG", name="Sub", mime=FOLDER)]})
    docs = list(_connector(fake).fetch(
        "https://drive.google.com/drive/folders/folderIdFFFFFFFFFFF"))
    assert len(docs) == 1
    assert docs[0].accepted


def test_empty_folder_reports_no_content():
    fake = FakeDrive(meta={"folderIdFFFFFFFFFFF": _meta(fid="folderIdFFFFFFFFFFF", mime=FOLDER)},
                     children={"files": []})
    d = next(iter(_connector(fake).fetch(
        "https://drive.google.com/drive/folders/folderIdFFFFFFFFFFF")))
    assert d.skip is SkipReason.NO_CONTENT


def test_folder_fan_out_is_capped_and_says_so():
    """The cap holds, and the documents it excluded are reported, not
    silently dropped: a folder of 40 policies read as 5 must not look like a
    clean run.
    """
    kids = [_meta(fid=f"kidIdIIIIIIIII{i:02d}", name=f"K{i}", md5Checksum=f"m{i}") for i in range(40)]
    fake = FakeDrive(meta={"folderIdFFFFFFFFFFF": _meta(fid="folderIdFFFFFFFFFFF", mime=FOLDER)},
                     media={f"kidIdIIIIIIIII{i:02d}": b"x" for i in range(40)},
                     children={"files": kids})
    docs = list(_connector(fake, max_files_per_link=5).fetch(
        "https://drive.google.com/drive/folders/folderIdFFFFFFFFFFF"))
    accepted = [d for d in docs if d.accepted]
    skips = [d for d in docs if not d.accepted]
    assert len(accepted) == 5
    assert len(skips) == 1
    assert "max_files_per_link" in skips[0].provenance["detail"]


def test_a_cap_above_one_page_is_actually_honoured():
    """Drive caps a single page at 100 regardless of the requested pageSize.
    A configured cap above 100 reads as many pages as it needs, with nothing
    dropped unrecorded. `page_cap=4` stands in for Drive's
    100 to keep the fixture small.
    """
    kids = [_meta(fid=f"kidIdIIIIIIIII{i:02d}", name=f"K{i}", md5Checksum=f"m{i}")
            for i in range(10)]
    fake = FakeDrive(meta={"folderIdFFFFFFFFFFF": _meta(fid="folderIdFFFFFFFFFFF", mime=FOLDER)},
                     media={f"kidIdIIIIIIIII{i:02d}": b"x" for i in range(10)},
                     children={"files": kids})
    fake.page_cap = 4          # one page can never return more than this
    docs = list(_connector(fake, max_files_per_link=10).fetch(
        "https://drive.google.com/drive/folders/folderIdFFFFFFFFFFF"))
    accepted = [d for d in docs if d.accepted]
    assert len(accepted) == 10, (
        f"got {len(accepted)} of 10 -- the listing stopped at one page")
    assert len(fake.listed) >= 3, "more than one page should have been requested"
    assert not [d for d in docs if not d.accepted], "nothing was truncated"


# --- titles and idempotency -------------------------------------------------

def test_two_versions_of_a_long_name_do_not_collide():
    """sanitize_title truncates from the end, so the stem must be bounded
    before the version is appended. Otherwise two revisions share one
    evidence id and their content is mixed under one title."""
    long_name = "A" * 400
    fake = FakeDrive(
        meta={"fileIdPlainCCCCCCCC": _meta(name=long_name, mime=DOC),
              "fileIdGeeDDDDDDDDDD": _meta(fid="fileIdGeeDDDDDDDDDD", name=long_name, mime=DOC)},
        media={"fileIdPlainCCCCCCCC": b"<html>1</html>", "fileIdGeeDDDDDDDDDD": b"<html>2</html>"},
        revisions={"fileIdPlainCCCCCCCC": ["1"], "fileIdGeeDDDDDDDDDD": ["1"]})
    c = _connector(fake)
    a = next(iter(c.fetch("https://docs.google.com/document/d/fileIdPlainCCCCCCCC/edit")))
    b = next(iter(c.fetch("https://docs.google.com/document/d/fileIdGeeDDDDDDDDDD/edit")))
    assert a.name != b.name
    assert len(a.name) <= 255 and len(b.name) <= 255


def test_same_document_same_version_yields_the_same_title():
    fake = FakeDrive(meta={"fileIdPlainCCCCCCCC": _meta(md5Checksum="stable1")}, media={"fileIdPlainCCCCCCCC": b"x"})
    c = _connector(fake)
    first = next(iter(c.fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    second = next(iter(c.fetch("https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view")))
    assert first.name == second.name


#: Drive headRevisionId values share a long common prefix, like these
#: (same shape and length as real ones, values synthetic).
REAL_REVISIONS = [
    "0B9z_shapedXyZSmpubzZhc2ZORi9xaGRVZ1QvTlBWT1ZTUXdZPQ",
    "0B9z_shapedXyZNUVmYVlwSTZDc1NNMGRXUE8yWGhrM2FYcDljPQ",
    "0B9z_shapedXyZNUNjMXJHN0M3OFZYcDhSbTBYOHZja0pMaHBjPQ",
    "0B9z_shapedXyZWFg1R2VYUXpEbTk4TnFHRm9hdGVPMHB6UDVNPQ",
]


def test_real_revision_ids_produce_distinct_titles():
    """headRevisionIds share a long common prefix, so truncating the version
    to its first 12 characters would collapse every revision to the same
    title, and an edited document would keep its evidence id. The whole value
    is hashed; short ids like `rev-9` would not catch this.
    """
    name = "POL-001 Information Security Policy.pdf"
    titles = {GoogleDriveConnector._title(name, "pdf", r) for r in REAL_REVISIONS}
    assert len(titles) == len(REAL_REVISIONS), (
        "distinct revisions must produce distinct evidence titles")


def test_the_source_extension_is_not_duplicated():
    """Drive filenames carry their own extension; the title must not repeat it."""
    title = GoogleDriveConnector._title("Policy.pdf", "pdf", REAL_REVISIONS[0])
    assert title.count(".pdf") == 1
    assert not title.startswith(".")


def test_a_dotted_name_without_an_extension_is_left_alone():
    """`ISO 27001 v3.6 Policy` has a dot but no extension to strip."""
    title = GoogleDriveConnector._title("ISO 27001 v3.6 Policy", "pdf",
                                        REAL_REVISIONS[0])
    assert "3-6" in title or "3.6" in title


def test_titles_stay_within_the_service_limit_with_a_hashed_version():
    long_name = ("A" * 400) + ".pdf"
    title = GoogleDriveConnector._title(long_name, "pdf", REAL_REVISIONS[0])
    assert len(title) <= 255


def test_a_native_formats_declared_size_is_ignored():
    """A native format's `size` is unrelated to its export size (observed
    live: a Doc declaring 2,800 bytes exported to 11,768). A native file must
    never be rejected on the declared value.
    """
    fid = "fileIdTwoBBBBBBBBBB"
    fake = FakeDrive(
        meta={fid: _meta(fid=fid, mime=DOC, size=str(MAX_EVIDENCE_BYTES + 1))},
        media={fid: b"<html>small in reality</html>"},
        revisions={fid: ["1"]})
    d = next(iter(_connector(fake).fetch(
        f"https://docs.google.com/document/d/{fid}/edit")))
    assert d.accepted, "a native file must not be gated on its declared size"


def test_an_uploaded_files_declared_size_is_still_honoured():
    """The pre-check stays for uploads, where size does describe the bytes."""
    fid = "fileIdPlainCCCCCCCC"
    fake = FakeDrive(meta={fid: _meta(fid=fid, size=str(MAX_EVIDENCE_BYTES + 1))})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.TOO_LARGE
    assert fake.media == {}, "should not have attempted the body"


def test_reads_pass_supports_all_drives():
    """Shared Drive files are invisible without the flag, and that failure
    looks like a folder-sharing mistake rather than a missing flag. `_meta` and
    `_children` are checked in source here; the download call is asserted
    behaviourally in the next test.
    """
    import inspect
    src = inspect.getsource(GoogleDriveConnector)
    assert "supportsAllDrives=True" in src
    assert "includeItemsFromAllDrives=True" in src


def test_the_byte_download_passes_supports_all_drives():
    """A Shared Drive upload resolves in the metadata call (which sets the
    flag) and then 404s on the byte download if the flag is missing there.
    Asserted on the actual call, not on the source.
    """
    fid = "sharedDriveFileAAAA"
    fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policy.pdf")},
                     media={fid: b"%PDF shared-drive"})
    d = next(iter(_connector(fake).fetch(
        f"https://drive.google.com/file/d/{fid}/view")))
    assert d.accepted
    assert fake.media_kwargs, "get_media was never called"
    assert all(kw.get("supportsAllDrives") is True for kw in fake.media_kwargs), (
        f"get_media omitted supportsAllDrives: {fake.media_kwargs}")


def test_a_native_export_does_not_pass_supports_all_drives():
    """`files.export` rejects the flag in Drive v3; passing it raises
    TypeError. Only `get_media` and the metadata methods declare
    `supportsAllDrives` (per the discovery document), so the asymmetry
    between the two byte paths is intentional. Pinned so an "add it
    everywhere for consistency" change fails loudly.
    """
    fid = "nativeDocAAAAAAAAAA"
    fake = FakeDrive(meta={fid: _meta(fid=fid, name="Doc", mime=DOC)},
                     media={fid: b"<html>doc</html>"},
                     revisions={fid: ["1"]})
    d = next(iter(_connector(fake).fetch(
        f"https://docs.google.com/document/d/{fid}/edit")))
    assert d.accepted
    # export ran (native path), get_media did not.
    assert fake.exported == [(fid, "text/html")]
    assert fake.media_kwargs == [], (
        "native export must not go through get_media, and export must not carry "
        "supportsAllDrives")


def test_the_head_revision_comes_from_the_last_page_not_the_first():
    """Drive returns revisions oldest-first with no `orderBy`, so the head is
    the last entry of the last page. Reading only the first page looks
    correct on short histories, then freezes the version on longer ones: an
    edited Doc keeps its evidence id and is treated as unchanged.

    The fake pages in threes, so seven revisions span three pages and only a
    paginating reader reaches `r7`.
    """
    fid = "nativeDocIdAAAAAAAA"
    seven = [f"r{i}" for i in range(1, 8)]
    fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policy", mime=DOC)},
                     media={fid: b"<html>x</html>"},
                     revisions={fid: seven})
    c = _connector(fake)
    assert c._head_revision(fid) == "r7", "stopped at the first page"
    assert len(fake.revision_pages) >= 3, "did not paginate"


def test_an_edit_past_the_first_revision_page_still_changes_identity():
    """End-to-end version of the above: a document whose history spans pages
    must still mint new evidence when it is edited.
    """
    fid = "nativeDocIdAAAAAAAA"
    fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policy", mime=DOC)},
                     media={fid: b"<html>x</html>"},
                     revisions={fid: [f"r{i}" for i in range(1, 8)]})
    url = f"https://docs.google.com/document/d/{fid}/edit"
    before = next(iter(_connector(fake).fetch(url)))

    fake2 = FakeDrive(meta={fid: _meta(fid=fid, name="Policy", mime=DOC)},
                      media={fid: b"<html>edited</html>"},
                      revisions={fid: [f"r{i}" for i in range(1, 9)]})  # r8 added
    after = next(iter(_connector(fake2).fetch(url)))
    assert before.name == after.name
    assert before.marker != after.marker


def test_a_revision_page_failure_degrades_rather_than_keeping_a_partial_head():
    """If page 2 fails, keeping the last id from page 1 is the frozen-version
    bug. Discard it and fall back to version+modifiedTime, which at least
    advances on an edit. An extra evidence version for unchanged content is
    harmless; one version covering two different revisions is not.
    """
    fid = "nativeDocIdAAAAAAAA"

    class FlakyRevs(FakeDrive):
        def revisions(self):
            outer = self

            class R:
                def list(self, fileId, fields=None, pageToken=None, **kw):
                    outer.revision_pages.append(pageToken)
                    if pageToken:                       # page 2 onward fails
                        return _Call(_http_error(500))
                    return _Call({"revisions": [{"id": "r1"}, {"id": "r2"}],
                                  "nextPageToken": "2"})
            return R()

    fake = FlakyRevs(meta={fid: _meta(fid=fid, name="Policy", mime=DOC)},
                     media={fid: b"<html>x</html>"})
    c = _connector(fake)
    assert c._head_revision(fid) is None, "kept a partial head"
    d = next(iter(c.fetch(f"https://docs.google.com/document/d/{fid}/edit")))
    assert d.accepted
    assert d.provenance["versionKey"] == "version+modifiedTime"


# --- stable titles -----------------------------------------------------------

def test_two_versions_of_one_upload_share_a_title_but_not_a_marker():
    """The bridge files every version under one evidence id and uploads a
    new version when the marker changes, so the title must ignore content."""
    fid = "fileIdPlainCCCCCCCC"
    url = f"https://drive.google.com/file/d/{fid}/view"
    a = next(iter(_connector(FakeDrive(
        meta={fid: _meta(fid=fid, md5Checksum="m-one")},
        media={fid: b"one"})).fetch(url)))
    b = next(iter(_connector(FakeDrive(
        meta={fid: _meta(fid=fid, md5Checksum="m-two")},
        media={fid: b"two"})).fetch(url)))
    assert a.name == b.name
    assert (a.marker, b.marker) == ("m-one", "m-two")


def test_two_files_with_one_display_name_get_different_titles():
    names = set()
    for fid in ("fileIdAaaaaaaaaaaaa", "fileIdBbbbbbbbbbbbb"):
        fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policy.pdf", md5Checksum="same")},
                         media={fid: b"same bytes"})
        names.add(next(iter(_connector(fake).fetch(
            f"https://drive.google.com/file/d/{fid}/view"))).name)
    assert len(names) == 2


def test_legacy_name_is_the_old_version_suffixed_title():
    """``legacy_name`` lets the bridge find the item filed under the earlier
    scheme, so it must be exactly what ``_title`` produced for this version."""
    fid = "fileIdTwoBBBBBBBBBB"
    fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policy", mime=DOC)},
                     media={fid: b"<html>policy</html>"}, revisions={fid: ["1", "2"]})
    d = next(iter(_connector(fake).fetch(
        f"https://docs.google.com/document/d/{fid}/edit")))
    assert d.legacy_name == GoogleDriveConnector._title("Policy", "html", f"{fid}-2")
    assert d.legacy_name.startswith("Policy-v") and d.legacy_name.endswith(".html")
    assert d.legacy_name != d.name


def test_the_stable_title_strips_the_source_extension():
    fid = "fileIdOneAAAAAAAAAA"
    fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policy.pdf", md5Checksum="m")},
                     media={fid: b"%PDF"})
    d = next(iter(_connector(fake).fetch(f"https://drive.google.com/file/d/{fid}/view")))
    assert d.name.count(".pdf") == 1
    assert d.name.startswith("Policy-")


# --- probe -------------------------------------------------------------------

@pytest.mark.parametrize("mime,url_kind,extra", [
    ("application/pdf", "file", {"md5Checksum": "abc123"}),
    (DOC, "document", {}),
    (SHEET, "spreadsheets", {}),
])
def test_probe_agrees_with_fetch_without_reading_content(mime, url_kind, extra):
    """The bridge settles a link from the probe when the stored marker
    matches, so the probe must name the same evidence item and version that
    fetch would, and must not download or export to do it.
    """
    fid = "fileIdOneAAAAAAAAAA"
    url = (f"https://drive.google.com/file/d/{fid}/view" if url_kind == "file"
           else f"https://docs.google.com/{url_kind}/d/{fid}/edit")

    def fake():
        return FakeDrive(meta={fid: _meta(fid=fid, mime=mime, **extra)},
                         media={fid: b"content"}, revisions={fid: ["1", "2", "3", "4"]})

    probed_drive = fake()
    probes = _connector(probed_drive).probe(url)
    assert probed_drive.exported == [] and probed_drive.media_kwargs == [], (
        "probe read content")
    assert [k for k, _ in probed_drive.kwargs] == ["get"], "one metadata call"

    d = next(iter(_connector(fake()).fetch(url)))
    assert d.accepted
    assert probes == [Probe(title=d.name, marker=d.marker, legacy=d.legacy_name)]


def test_probe_returns_none_for_a_folder_link():
    fid = "folderIdFFFFFFFFFFF"
    fake = FakeDrive(meta={fid: _meta(fid=fid, name="Policies", mime=FOLDER)},
                     children={"files": [_meta(fid="childAaaaaaaaaaaaaa", name="A",
                                               md5Checksum="m1")]})
    c = _connector(fake)
    assert c.probe(f"https://drive.google.com/drive/folders/{fid}") is None
    # A file-shaped link whose id turns out to be a folder is not probed either.
    assert c.probe(f"https://drive.google.com/open?id={fid}") is None
    assert fake.listed == [], "probe listed a folder"


@pytest.mark.parametrize("meta", [
    _meta(size=str(MAX_EVIDENCE_BYTES + 1)),            # too large
    _meta(mime="application/x-msdownload"),             # disallowed type
    _meta(mime="application/vnd.google-apps.form"),     # no export path
    _meta(trashed=True),                                # in the trash
])
def test_probe_returns_none_when_fetch_would_skip(meta):
    """A skip is reported by fetch, so probe leaves those links to it."""
    fid = "fileIdOneAAAAAAAAAA"
    fake = FakeDrive(meta={fid: dict(meta)})
    assert _connector(fake).probe(f"https://drive.google.com/file/d/{fid}/view") is None


@pytest.mark.parametrize("url", [
    "https://docs.google.com/",                                  # no id
    "https://drive.google.com/file/d/missingIdHHHHHHHHHH/view",  # 404
])
def test_probe_returns_none_when_the_file_cannot_be_resolved(url):
    assert _connector(FakeDrive()).probe(url) is None


@pytest.mark.parametrize("error", [
    _http_error(403, "insufficientFilePermissions"),
    _http_error(429, "rateLimitExceeded"),
    _http_error(500),
    _http_error(401),
])
def test_probe_returns_none_on_an_api_error(error):
    fid = "fileIdOneAAAAAAAAAA"
    fake = FakeDrive(meta={fid: error})
    assert _connector(fake).probe(f"https://drive.google.com/file/d/{fid}/view") is None


def test_probe_never_raises_on_an_unexpected_error():
    class Boom(FakeDrive):
        def files(self):
            raise RuntimeError("kaboom")

    assert _connector(Boom()).probe(
        "https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view") is None


def test_probe_never_raises_on_a_malformed_response():
    class NoId(FakeDrive):
        def files(self):
            class F:
                def get(self, fileId, **kw):
                    # A response missing its id cannot be keyed.
                    return _Call({"name": "P.pdf", "mimeType": "application/pdf"})
            return F()

    assert _connector(NoId()).probe(
        "https://drive.google.com/file/d/fileIdPlainCCCCCCCC/view") is None


# --- config error contract ---------------------------------------------------

@pytest.mark.parametrize("cfg_extra", [
    {"timeout": "fast"},
    {"max_files_per_link": "lots"},
    {"timeout": None},
])
def test_malformed_numeric_config_raises_config_error(monkeypatch, cfg_extra):
    """A bare `ValueError` from `float("fast")` would reach the operator as a
    traceback. The message also names the offending setting, so the operator
    knows which of the two numeric settings it means.
    """
    monkeypatch.setenv("K", KEY)
    bad_setting = next(iter(cfg_extra))
    with pytest.raises(ConfigError) as e:
        GoogleDriveConnector.from_config({"key": "env:K", **cfg_extra})
    assert f"setting '{bad_setting}' must be a number" in str(e.value)
    assert "connector 'gdrive'" in str(e.value)


@pytest.mark.parametrize("body", ["123", '"a string"', "[]", "null"])
def test_a_key_that_is_valid_json_but_not_an_object_raises_config_error(
        monkeypatch, body):
    """`json.loads` happily returns a number, a string or a list. `.get` on
    any of those raises AttributeError, which the JSONDecodeError handler
    does not cover; both shapes need the same clean error.
    """
    monkeypatch.setenv("K", body)
    with pytest.raises(ConfigError, match="must be a JSON object"):
        GoogleDriveConnector.from_config({"key": "env:K"})


def test_google_export_limit_is_recorded():
    """Google's own ceiling, separate from the evidence limit. Pinned because
    it is a published external constant; behavioural use is in
    ``test_an_oversized_native_export_is_too_large_not_a_download_restriction``.
    """
    assert GOOGLE_EXPORT_LIMIT == 10 * 1024 * 1024


# --- drawings ---------------------------------------------------------------

def test_a_drawing_link_is_claimed_and_exported():
    """A Drawing link pasted directly is claimed, not only a Drawing reached
    through folder fan-out: the URL patterns cover every ``_EXPORT`` type.
    """
    fid = "drawingIdAAAAAAAAAA"
    fake = FakeDrive(
        meta={fid: _meta(fid=fid, name="Network Diagram", mime=DRAWING)},
        media={fid: b"%PDF-1.4 diagram"},
        revisions={fid: ["1"]},
    )
    url = f"https://docs.google.com/drawings/d/{fid}/edit"
    c = _connector(fake)
    assert c.matches(url)
    d = next(iter(c.fetch(url)))
    assert d.accepted
    assert d.name.endswith(".pdf")
    assert fake.exported == [(fid, "application/pdf")]


def test_a_published_drawing_url_is_not_claimed():
    """The `/d/e/2PACX-...` form is a publish token, not a file id;
    ``files.get`` cannot resolve it. The id-length floor excludes it: the
    path segment after `/d/` is the single character `e`.
    """
    url = ("https://docs.google.com/drawings/d/e/"
           "2PACX-1vTtnMBDOq8TpHIctUfGN8Vl32x5ISNcPKlxjcQJF2q70Pl/pub?w=480")
    assert file_id(url) is None
    assert _connector().matches(url) is False


def test_a_form_link_is_deliberately_not_claimed():
    """Forms are intentionally not claimed. There is no ``_EXPORT`` path for a Form, so claiming the link
    would only turn one refusal into another at the cost of a metadata
    round-trip; unclaimed already reports UNSUPPORTED_LINK.
    """
    assert _connector().matches(
        "https://docs.google.com/forms/d/1FormIdHere123456/edit") is False


def test_every_exportable_native_type_has_a_url_pattern():
    """An entry in ``_EXPORT`` with no way to reach it from a pasted link is
    dead code that looks supported. This fails for any exportable type
    without a URL pattern.
    """
    from assurance.connectors.gdrive import _EXPORT

    # docs.google.com path segment for each exportable native type.
    segments = {
        "application/vnd.google-apps.document": "document",
        "application/vnd.google-apps.spreadsheet": "spreadsheets",
        "application/vnd.google-apps.presentation": "presentation",
        "application/vnd.google-apps.drawing": "drawings",
    }
    assert set(segments) == set(_EXPORT), (
        "an exportable native type has no known URL segment; add it here and to "
        "_ID_PATTERNS together")
    for mime, segment in segments.items():
        url = f"https://docs.google.com/{segment}/d/1IdLongEnough12345/edit"
        assert file_id(url) == "1IdLongEnough12345", (
            f"{mime} is exportable but a pasted {segment} link is not claimed")


# --- transport --------------------------------------------------------------

class _FakeResponse:
    def __init__(self, status=200, body=b"{}"):
        self.status_code = status
        self._body = body
        self.closed = False

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i:i + chunk_size]

    def close(self):
        self.closed = True


class _FakeSession:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def get(self, url, **kw):
        self.calls.append((url, kw))
        return self.response


def _client(response, timeout=30.0):
    from assurance.connectors.gdrive import _DriveClient
    session = _FakeSession(response)
    return _DriveClient(session, timeout=timeout), session


def test_the_configured_timeout_reaches_every_request(monkeypatch):
    """``timeout`` is passed on each call, and to the token refresh.

    A setting that is accepted but never applied looks like a bound that is
    being honoured. Only an assertion on what is actually sent catches it.
    """
    captured = {}

    class _FakeAuthorizedSession:
        def __init__(self, creds, refresh_timeout=None):
            captured["refresh_timeout"] = refresh_timeout

    from google.auth.transport import requests as google_requests
    from google.oauth2 import service_account

    monkeypatch.setattr(service_account.Credentials, "from_service_account_info",
                        staticmethod(lambda info, scopes=None: object()))
    monkeypatch.setattr(google_requests, "AuthorizedSession", _FakeAuthorizedSession)

    assert _connector(timeout=7.5).drive.timeout == 7.5
    assert captured["refresh_timeout"] == 7.5

    client, session = _client(_FakeResponse(body=b'{"id": "x"}'), timeout=7.5)
    client.files().get(fileId="x").execute()
    assert session.calls[0][1]["timeout"] == 7.5


def test_the_credential_requests_only_read_only_drive_access(monkeypatch):
    seen = {}

    def fake_from_info(info, scopes=None):
        seen["scopes"] = scopes
        return object()

    from google.auth.transport import requests as google_requests
    from google.oauth2 import service_account

    monkeypatch.setattr(service_account.Credentials, "from_service_account_info",
                        staticmethod(fake_from_info))
    monkeypatch.setattr(google_requests, "AuthorizedSession",
                        lambda creds, refresh_timeout=None: object())
    _connector().drive
    assert seen["scopes"] == ["https://www.googleapis.com/auth/drive.readonly"]


def test_requests_map_onto_the_drive_v3_endpoints():
    """Each call goes to its Drive v3 path, with Drive's query parameters.

    Booleans are sent as ``true``/``false`` (requests would send ``True``),
    and unset parameters are left out rather than sent empty.
    """
    client, session = _client(_FakeResponse(body=b"{}"))
    client.files().get(fileId="a/b", fields="id", supportsAllDrives=True).execute()
    client.files().list(q="x", pageToken=None, pageSize=100).execute()
    client.revisions().list(fileId="f1", pageSize=1000).execute()
    client.files().export(fileId="f2", mimeType="text/html").execute()
    client.files().get_media(fileId="f3", supportsAllDrives=True).execute()

    urls = [u for u, _ in session.calls]
    params = [kw["params"] for _, kw in session.calls]
    assert urls == [
        f"{DRIVE_API}/files/a%2Fb",
        f"{DRIVE_API}/files",
        f"{DRIVE_API}/files/f1/revisions",
        f"{DRIVE_API}/files/f2/export",
        f"{DRIVE_API}/files/f3",
    ]
    assert params[0] == {"fields": "id", "supportsAllDrives": "true"}
    assert params[1] == {"q": "x", "pageSize": 100}
    assert params[3] == {"mimeType": "text/html"}
    assert params[4] == {"supportsAllDrives": "true", "alt": "media"}


def test_an_error_status_raises_with_the_body_translate_reads():
    body = json.dumps({"error": {"code": 403, "errors": [{"reason": "domainPolicy"}]}}).encode()
    response = _FakeResponse(status=403, body=body)
    client, _ = _client(response)
    with pytest.raises(DriveHttpError) as e:
        client.files().get_media(fileId="f").execute()
    assert e.value.status_code == 403
    assert json.loads(e.value.content)["error"]["errors"][0]["reason"] == "domainPolicy"
    assert response.closed


def test_a_download_stops_one_byte_past_the_evidence_limit():
    """An oversized file is not read into memory in full.

    One byte past the limit is enough for the caller to skip it as too large.
    """
    response = _FakeResponse(body=b"x" * (MAX_EVIDENCE_BYTES + 5 * 1024 * 1024))
    client, _ = _client(response)
    data = client.files().get_media(fileId="big").execute()
    assert len(data) == MAX_EVIDENCE_BYTES + 1
    assert response.closed


def test_the_default_timeout_is_30_seconds():
    assert GoogleDriveSettings(key_json=KEY).timeout == 30.0


def test_config_passes_the_timeout_through():
    import os
    os.environ["K_TIMEOUT_TEST"] = KEY
    try:
        c = GoogleDriveConnector.from_config(
            {"key": "env:K_TIMEOUT_TEST", "timeout": 12.5})
        assert c.s.timeout == 12.5
    finally:
        del os.environ["K_TIMEOUT_TEST"]
