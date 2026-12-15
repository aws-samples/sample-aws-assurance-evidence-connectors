"""Google Drive connector live tests. Skipped unless configured; point them at
your own project and fixture documents.

The offline tests use a fake Drive service, which cannot prove that a real
export returns bytes, that `headRevisionId` is absent on a native Doc, or
that the credential authenticates. This tier does.

## Running

    export GOOGLE_SA_KEY="$(cat /path/to/service-account.json)"
    export GDRIVE_TEST_FILE_ID=<id of a file shared with the reader>     # optional
    export GDRIVE_TEST_NATIVE_FILE_ID=<id of a shared Google Doc>        # optional
    export GDRIVE_TEST_FOLDER_ID=<id of a shared folder>                 # optional

    python3 -m pytest test/test_gdrive_live.py -v

With only `GOOGLE_SA_KEY` set, the authentication, reader-identity, write
refusal, scope sweep, evidence-id distinctness and unresolvable-id checks run;
only the tests naming a specific fixture skip.
"""

import json
import os

import pytest

from assurance.connectors.gdrive import GoogleDriveConnector
from assurance.core import MAX_EVIDENCE_BYTES, SkipReason

KEY_SPEC = "env:GOOGLE_SA_KEY"

pytestmark = pytest.mark.skipif(
    not os.environ.get("GOOGLE_SA_KEY"),
    reason="set GOOGLE_SA_KEY to the service-account JSON to run the live tier",
)


@pytest.fixture(scope="module")
def connector():
    return GoogleDriveConnector.from_config({"key": KEY_SPEC})


def _need(var):
    value = os.environ.get(var)
    if not value:
        pytest.skip(f"set {var} to run this test")
    return value


# --- authentication and scope ------------------------------------------------

def test_the_credential_authenticates(connector):
    """A listing that returns zero files is a success: a broken credential
    raises, an empty scope returns an empty list.
    """
    resp = connector.drive.files().list(pageSize=1, fields="files(id)").execute()
    assert "files" in resp


def test_the_reader_address_matches_the_key(connector):
    expected = json.loads(os.environ["GOOGLE_SA_KEY"])["client_email"]
    assert connector.reader_address == expected


def test_visible_scope_reports_and_is_well_formed(connector):
    """Prints the visible scope and asserts the listing shape downstream
    tests rely on: a `files` key and the id/name/mimeType fields used to pick
    fixtures. No count assertion: the reader owns no Drive, so zero shared
    files is a legitimate answer, not a fault.
    """
    resp = connector.drive.files().list(
        pageSize=100, fields="files(id,name,mimeType)").execute()
    assert "files" in resp, f"Drive listing has no 'files' key: {resp!r}"
    files = resp["files"]
    for f in files:
        assert f.get("id"), f"listed file has no id: {f!r}"
        assert f.get("name"), f"listed file has no name: {f!r}"
        assert f.get("mimeType"), f"listed file has no mimeType: {f!r}"
    print(f"\nreader {connector.reader_address} can see {len(files)} file(s):")
    for f in files:
        native = f["mimeType"].startswith("application/vnd.google-apps.")
        print(f"  [{'native' if native else 'binary'}] {f['name']}  {f['id']}")
    if not files:
        print("  (nothing shared yet — share a document with the address above)")


def test_the_reader_cannot_write(connector):
    """Even with the full `drive` scope, the service account cannot create a
    file in its own My Drive, because it has no storage quota.

    This does not make the account read-only: it can still write to files
    shared with it as editor and to Shared Drives. The connector's read-only
    guarantee is the `drive.readonly` scope it requests.
    """
    writable = GoogleDriveConnector.from_config({"key": KEY_SPEC})
    writable.SCOPES = ("https://www.googleapis.com/auth/drive",)
    resp = writable.drive.session.post(
        "https://www.googleapis.com/upload/drive/v3/files?uploadType=media",
        data=b"x", headers={"Content-Type": "text/plain"}, timeout=30)
    assert resp.status_code == 403, resp.text[:300]
    assert "storageQuota" in resp.text or "storage" in resp.text.lower()


# --- sweep everything in scope ----------------------------------------------

def test_every_document_in_scope_is_fetchable(connector):
    """Iterates the reader's entire visible scope and puts each document
    through `fetch`. Every result must be a decided outcome: accepted with
    content, or a skip naming a cause.
    """
    files = connector.drive.files().list(
        pageSize=100, fields="files(id,name,mimeType)").execute().get("files", [])
    if not files:
        pytest.skip("nothing shared with the reader yet")

    accepted = skipped = 0
    for f in files:
        folder = f["mimeType"] == "application/vnd.google-apps.folder"
        url = (f"https://drive.google.com/drive/folders/{f['id']}" if folder
               else f"https://drive.google.com/file/d/{f['id']}/view")
        docs = list(connector.fetch(url))
        assert docs, f"{f['name']}: fetch yielded nothing at all"
        for d in docs:
            if d.accepted:
                assert d.content, f"{d.name}: accepted but carries no bytes"
                assert d.provenance.get("version"), f"{d.name}: no version identity"
                accepted += 1
            else:
                assert d.skip is not None
                skipped += 1
        print(f"  {'folder' if folder else 'file  '} {f['name'][:52]:<52} "
              f"-> {len(docs)} doc(s)")
    print(f"\nswept {len(files)} item(s) in scope: {accepted} accepted, "
          f"{skipped} skipped")
    assert accepted > 0, "nothing in scope could be fetched"


def test_every_accepted_document_gets_a_distinct_evidence_id(connector):
    """Two different documents must never share an evidence id. Live rather
    than offline because real headRevisionId values share a long common
    prefix, which a truncated suffix would collapse.
    """
    files = [f for f in connector.drive.files().list(
                 pageSize=100, fields="files(id,name,mimeType)"
             ).execute().get("files", [])
             if f["mimeType"] != "application/vnd.google-apps.folder"]
    if len(files) < 2:
        pytest.skip("needs at least two shared documents")

    titles = {}
    for f in files:
        d = next(iter(connector.fetch(
            f"https://drive.google.com/file/d/{f['id']}/view")))
        if d.accepted:
            titles.setdefault(d.name, []).append(f["name"])
    clashes = {k: v for k, v in titles.items() if len(v) > 1}
    assert not clashes, f"distinct documents share an evidence id: {clashes}"
    print(f"\n{len(titles)} distinct evidence id(s) from "
          f"{sum(len(v) for v in titles.values())} document(s)")


def test_an_unknown_id_is_indistinguishable_from_an_unshared_one(connector):
    """Drive does not confirm existence, so an unknown id and an unshared one
    look identical. Uses a well-formed id that does not resolve; set
    GDRIVE_TEST_UNSHARED_FILE_ID to assert against a real unshared document.
    """
    d = next(iter(connector.fetch(
        "https://drive.google.com/file/d/1ZzZzUnknownIdThatDoesNotResolve/view")))
    assert d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS
    assert "not shared" in d.provenance["detail"]


# --- reading a real uploaded file -------------------------------------------

def test_fetches_a_shared_uploaded_file(connector):
    fid = _need("GDRIVE_TEST_FILE_ID")
    docs = list(connector.fetch(f"https://drive.google.com/file/d/{fid}/view"))
    assert len(docs) == 1
    d = docs[0]
    assert d.skip is None, f"unexpected skip: {d.skip} {d.provenance}"
    assert d.content and len(d.content) > 0
    assert len(d.content) <= MAX_EVIDENCE_BYTES
    assert d.provenance["versionKey"] in ("md5Checksum", "headRevisionId", "version")
    print(f"\nfetched {d.name}  ({len(d.content):,} bytes, "
          f"{d.provenance['versionKey']}={d.provenance['version']})")


def test_an_uploaded_file_carries_a_checksum(connector):
    """Uploaded files have stored bytes, so md5Checksum exists for them."""
    fid = _need("GDRIVE_TEST_FILE_ID")
    meta = connector.drive.files().get(
        fileId=fid, fields="mimeType,md5Checksum").execute()
    if meta["mimeType"].startswith("application/vnd.google-apps."):
        pytest.skip("GDRIVE_TEST_FILE_ID points at a native format, not an upload")
    assert meta.get("md5Checksum"), "an uploaded file should expose md5Checksum"


# --- reading a real native Google Doc ---------------------------------------

def test_fetches_a_shared_native_doc_by_export(connector):
    """The path the offline fake cannot prove: a real export returning bytes."""
    fid = _need("GDRIVE_TEST_NATIVE_FILE_ID")
    docs = list(connector.fetch(f"https://docs.google.com/document/d/{fid}/edit"))
    assert len(docs) == 1
    d = docs[0]
    assert d.skip is None, f"unexpected skip: {d.skip} {d.provenance}"
    assert d.name.endswith(".html")
    assert d.provenance["exportedAs"] == "text/html"
    assert b"<" in d.content, "an HTML export should contain markup"
    print(f"\nexported {d.name}  ({len(d.content):,} bytes)")


def test_a_native_doc_exposes_neither_a_checksum_nor_a_head_revision(connector):
    """A native format has no stored bytes, so no checksum, and no
    `headRevisionId` either. That is why identity comes from the
    revisions collection. If Google ever starts returning these for native
    formats, this test fails.
    """
    fid = _need("GDRIVE_TEST_NATIVE_FILE_ID")
    meta = connector.drive.files().get(
        fileId=fid,
        fields="mimeType,md5Checksum,sha256Checksum,headRevisionId,version",
    ).execute()
    assert meta["mimeType"].startswith("application/vnd.google-apps."), \
        "GDRIVE_TEST_NATIVE_FILE_ID should point at a Google Doc, Sheet or Slides"
    assert meta.get("md5Checksum") is None, "native formats have no md5Checksum"
    assert meta.get("sha256Checksum") is None, "native formats have no sha256Checksum"
    assert meta.get("headRevisionId") is None, \
        "native formats were observed to expose no headRevisionId either"
    assert meta.get("version"), "version is the only counter files.get returns"


def test_a_native_doc_has_a_readable_revisions_collection(connector):
    """Where a native document's version identity actually comes from."""
    fid = _need("GDRIVE_TEST_NATIVE_FILE_ID")
    revs = connector.drive.revisions().list(
        fileId=fid, fields="revisions(id)").execute().get("revisions", [])
    assert revs, "a native Doc should expose at least one revision"
    print(f"\n{len(revs)} revision(s), latest id {revs[-1]['id']}")


def test_native_and_uploaded_files_use_different_version_keys(connector):
    """The native/uploaded asymmetry should be visible in provenance."""
    nat = _need("GDRIVE_TEST_NATIVE_FILE_ID")
    up = _need("GDRIVE_TEST_FILE_ID")
    n = next(iter(connector.fetch(f"https://docs.google.com/document/d/{nat}/edit")))
    b = next(iter(connector.fetch(f"https://drive.google.com/file/d/{up}/view")))
    assert n.provenance["versionKey"] == "revisionId"
    assert b.provenance["versionKey"] == "md5Checksum"
    print(f"\nnative   {n.name}\nuploaded {b.name}")


def test_re_reading_an_unchanged_doc_gives_the_same_evidence_id(connector):
    """Idempotency, against the real service rather than a fake."""
    fid = _need("GDRIVE_TEST_NATIVE_FILE_ID")
    url = f"https://docs.google.com/document/d/{fid}/edit"
    first = next(iter(connector.fetch(url)))
    second = next(iter(connector.fetch(url)))
    assert first.name == second.name


# --- scope boundary, live ---------------------------------------------------

def test_an_unshared_document_is_not_readable(connector):
    """Set GDRIVE_TEST_UNSHARED_FILE_ID to a document that is not shared with
    the reader. The reader is told nothing about a file it has no grant on,
    not even that it exists.
    """
    fid = _need("GDRIVE_TEST_UNSHARED_FILE_ID")
    d = next(iter(connector.fetch(f"https://drive.google.com/file/d/{fid}/view")))
    assert d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS


def test_folder_link_fans_out_one_level(connector):
    fid = _need("GDRIVE_TEST_FOLDER_ID")
    docs = list(connector.fetch(f"https://drive.google.com/drive/folders/{fid}"))
    assert docs, "a shared folder should yield at least one document or a skip"
    for d in docs:
        assert d.accepted or d.skip is not None
    print(f"\nfolder yielded {len(docs)} document(s): "
          f"{sum(1 for d in docs if d.accepted)} accepted")
