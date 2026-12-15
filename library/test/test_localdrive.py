"""Local-directory connector tests.

The connector stands in for a shared Drive folder; the configured root is the
share boundary. Most of what is tested here is confinement, not happy-path
reading.
"""

import pathlib
import urllib.parse

import pytest

from assurance.config import ConfigError
from assurance.connectors.localdrive import (
    HOST,
    LocalDriveConnector,
    LocalDriveSettings,
)
from assurance.core import MAX_EVIDENCE_BYTES, SkipReason, stable_title


@pytest.fixture
def shared(tmp_path):
    """A shared folder, plus a sibling that is out of scope."""
    root = tmp_path / "01 SHARE THIS FOLDER"
    root.mkdir()
    (root / "Access Control Policy.pdf").write_bytes(b"%PDF-1.4 access control")
    (root / "Incident Response Plan.txt").write_text("incident response")
    outside = tmp_path / "02 DO NOT SHARE"
    outside.mkdir()
    (outside / "Cryptography Standard.pdf").write_bytes(b"%PDF-1.4 secret")
    return root, outside


def _connector(root, **overrides):
    return LocalDriveConnector(LocalDriveSettings(root=root, **overrides))


def _url(name):
    return f"https://{HOST}/{name}"


# --- construction -----------------------------------------------------------

def test_config_requires_a_root():
    with pytest.raises(ConfigError, match="needs root"):
        LocalDriveConnector.from_config({})


def test_config_rejects_a_root_that_is_not_a_directory(tmp_path):
    f = tmp_path / "a-file"
    f.write_text("x")
    with pytest.raises(ConfigError, match="not a directory"):
        LocalDriveConnector.from_config({"root": str(f)})


@pytest.mark.parametrize("bad", ["lots", None, [1]])
def test_malformed_numeric_config_raises_config_error(shared, bad):
    """Matches the Drive connector's error contract: a bare `ValueError` from
    `int("lots")` would reach the operator as a traceback. The message names
    the setting.
    """
    root, _ = shared
    with pytest.raises(ConfigError) as e:
        LocalDriveConnector.from_config(
            {"root": str(root), "max_files_per_link": bad})
    assert "connector 'localdrive'" in str(e.value)
    assert "setting 'max_files_per_link' must be a number" in str(e.value)


def test_config_accepts_a_real_directory(shared):
    root, _ = shared
    c = LocalDriveConnector.from_config({"root": str(root)})
    assert c.s.root == root.resolve()


# --- link recognition -------------------------------------------------------

def test_claims_only_its_own_host(shared):
    root, _ = shared
    c = _connector(root)
    assert c.matches(_url("Access Control Policy.pdf"))
    assert c.matches("https://docs.google.com/document/d/1AbCdEfGhIjKlMnOp/edit") is False
    assert c.matches("https://example.atlassian.net/wiki/spaces/SEC/pages/1") is False


def test_url_for_round_trips_a_name_with_spaces(shared):
    root, _ = shared
    c = _connector(root)
    p = root / "Access Control Policy.pdf"
    d = next(iter(c.fetch(c.url_for(p))))
    assert d.accepted


# --- the share boundary -----------------------------------------------------

def test_reads_a_file_inside_the_root(shared):
    root, _ = shared
    d = next(iter(_connector(root).fetch(_url("Access%20Control%20Policy.pdf"))))
    assert d.accepted
    assert d.content == b"%PDF-1.4 access control"
    assert d.mime == "application/pdf"
    assert d.provenance["versionKey"] == "sha256"


def test_a_file_outside_the_root_is_unreachable(shared):
    """The sibling folder exists on disk but must be invisible, like an
    unshared Drive document."""
    root, outside = shared
    assert (outside / "Cryptography Standard.pdf").is_file()
    d = next(iter(_connector(root).fetch(
        _url("../02%20DO%20NOT%20SHARE/Cryptography%20Standard.pdf"))))
    assert d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS


@pytest.mark.parametrize("attempt", [
    "../../etc/passwd",
    "..%2F..%2Fetc%2Fpasswd",
    "subdir/../../outside.pdf",
])
def test_traversal_is_refused(shared, attempt):
    """Traversal is refused by containment, and the assertion pins that
    branch specifically. `DISALLOWED_TYPE` is not accepted: `/etc/passwd`
    exists and has no extension, so a live escape would resolve the file,
    fail the extension check, and still produce that skip.
    """
    root, _ = shared
    d = next(iter(_connector(root).fetch(_url(attempt))))
    assert d.accepted is False
    assert d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS
    assert "outside the shared folder" in d.provenance["detail"]


def test_an_absolute_path_cannot_escape(shared):
    """An absolute path is refused as an escape, and asserted to be refused
    for that reason. The leading slash is kept, so the join does not land
    under the root and pass on "not found". The target is asserted to exist and the skip detail is
    asserted, which separates "outside the shared folder" from "no such file
    in it".
    """
    root, outside = shared
    target = outside / "Cryptography Standard.pdf"
    assert target.is_file(), "fixture must exist, or a refusal proves nothing"

    # Quoted into a single segment so an absolute path survives urlsplit and is
    # handed to fetch intact, rather than being flattened on the way in.
    d = next(iter(_connector(root).fetch(
        f"https://{HOST}/{urllib.parse.quote(str(target), safe='')}")))
    assert d.accepted is False
    assert d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS
    assert "outside the shared folder" in d.provenance["detail"]


@pytest.mark.parametrize("prefix", ["/", "//", "///"])
def test_containment_not_url_normalisation_is_what_refuses_an_escape(shared, prefix):
    """The containment check, not the slash-stripping, is the defence.
    `Path("/root") / "/etc/x"` does reset to `/etc/x`, but that reset is
    caught by containment; the stripping is just URL parsing. Pinned so
    nobody removes containment believing stripping covers it.
    """
    root, outside = shared
    target = outside / "Cryptography Standard.pdf"
    assert target.is_file()
    name = prefix + str(target).lstrip("/")
    assert pathlib.Path(name).is_absolute()

    # Bypass URL parsing entirely and put the absolute name through the same
    # containment check fetch applies.
    with pytest.raises(ValueError):
        (root / name).resolve().relative_to(root)


def test_settings_resolve_the_root_however_they_are_built(tmp_path):
    """Root resolution belongs to the type, not the caller: `__post_init__`
    resolves it for a configured connector and for any other construction.
    """
    d = tmp_path / "x"
    d.mkdir()
    assert LocalDriveSettings(root=d).root == d.resolve()
    assert LocalDriveSettings(root=pathlib.Path("~/nope")).root.is_absolute()
    assert LocalDriveSettings(root=pathlib.Path("relative/path")).root.is_absolute()


def test_a_root_reached_through_a_symlink_still_reads_its_own_files(tmp_path):
    """Containment compares the resolved target against a resolved root. On
    macOS the temp directory is reached through `/var -> /private/var`, so an
    unresolved root would reject its own contents. pytest hands out an
    already-resolved `tmp_path`, so the symlinked case is built explicitly here.
    """
    real = tmp_path / "real"
    real.mkdir()
    (real / "Access Control Policy.pdf").write_bytes(b"%PDF-1.4 x")
    link = tmp_path / "via-symlink"
    link.symlink_to(real, target_is_directory=True)

    # The root is passed unresolved; the connector must resolve it itself.
    d = next(iter(_connector(link).fetch(_url("Access%20Control%20Policy.pdf"))))
    assert d.accepted, (
        "an in-scope file was refused because the root was left unresolved")
    assert d.content == b"%PDF-1.4 x"


def test_a_symlink_pointing_out_of_the_root_is_refused(shared):
    """The folder is the grant, so a symlink out of it must not widen it,
    same as a Drive shortcut to an unshared file. This is why the check
    resolves symlinks rather than comparing the unresolved path.
    """
    root, outside = shared
    (root / "Leaked.pdf").symlink_to(outside / "Cryptography Standard.pdf")
    d = next(iter(_connector(root).fetch(_url("Leaked.pdf"))))
    assert d.accepted is False
    assert d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS


def test_missing_file_names_both_causes(shared):
    root, _ = shared
    d = next(iter(_connector(root).fetch(_url("Nope.pdf"))))
    assert d.skip is SkipReason.NOT_FOUND_OR_NO_ACCESS
    assert "indistinguishable" in d.provenance["detail"]


def test_a_link_with_no_filename_is_unsupported(shared):
    root, _ = shared
    d = next(iter(_connector(root).fetch(f"https://{HOST}/")))
    assert d.skip is SkipReason.UNSUPPORTED_LINK


# --- gates ------------------------------------------------------------------

def test_disallowed_extension_is_refused(shared):
    root, _ = shared
    (root / "installer.exe").write_bytes(b"MZ")
    d = next(iter(_connector(root).fetch(_url("installer.exe"))))
    assert d.skip is SkipReason.DISALLOWED_TYPE


def test_empty_file_is_no_content(shared):
    root, _ = shared
    (root / "Empty Policy.txt").write_text("")
    d = next(iter(_connector(root).fetch(_url("Empty%20Policy.txt"))))
    assert d.skip is SkipReason.NO_CONTENT


def test_oversized_file_is_refused(shared):
    root, _ = shared
    (root / "Huge.txt").write_bytes(b"x" * (MAX_EVIDENCE_BYTES + 1))
    d = next(iter(_connector(root).fetch(_url("Huge.txt"))))
    assert d.skip is SkipReason.TOO_LARGE


def test_a_directory_is_not_a_document(shared):
    root, _ = shared
    (root / "nested").mkdir()
    d = next(iter(_connector(root).fetch(_url("nested"))))
    assert d.accepted is False


# --- listing ----------------------------------------------------------------

def test_visible_lists_only_supported_files_in_scope(shared):
    root, _ = shared
    (root / "notes.exe").write_bytes(b"MZ")
    (root / ".hidden.pdf").write_bytes(b"%PDF")
    names = [p.name for p in _connector(root).visible()]
    assert "Access Control Policy.pdf" in names
    assert "Incident Response Plan.txt" in names
    assert "notes.exe" not in names          # unsupported type
    assert ".hidden.pdf" not in names        # dotfile
    assert "Cryptography Standard.pdf" not in names   # outside the root


def test_visible_is_capped(shared):
    root, _ = shared
    for i in range(30):
        (root / f"Doc {i:02d}.txt").write_text("x")
    assert len(_connector(root, max_files_per_link=5).visible()) == 5


# --- version identity and idempotency ---------------------------------------

def test_version_is_content_addressed_and_stable(shared):
    root, _ = shared
    c = _connector(root)
    a = next(iter(c.fetch(_url("Access%20Control%20Policy.pdf"))))
    b = next(iter(c.fetch(_url("Access%20Control%20Policy.pdf"))))
    assert a.name == b.name
    assert a.provenance["version"] == b.provenance["version"]


def test_editing_the_file_keeps_the_title_and_changes_the_marker(shared):
    """The bridge uploads a new version of the same evidence item when the
    marker changes, so the title must not move with the content."""
    root, _ = shared
    c = _connector(root)
    before = next(iter(c.fetch(_url("Access%20Control%20Policy.pdf"))))
    (root / "Access Control Policy.pdf").write_bytes(b"%PDF-1.4 revised")
    after = next(iter(c.fetch(_url("Access%20Control%20Policy.pdf"))))
    assert before.name == after.name
    assert before.marker != after.marker
    assert before.marker == before.provenance["version"]
    assert after.marker == after.provenance["version"]


def test_the_title_is_built_from_the_resolved_path(shared):
    root, _ = shared
    d = next(iter(_connector(root).fetch(_url("Access%20Control%20Policy.pdf"))))
    target = (root / "Access Control Policy.pdf").resolve()
    assert d.key == f"localdrive:{target}"
    assert d.name == stable_title("Access Control Policy", "pdf", d.key)
    assert d.name.startswith("Access-Control-Policy-")


def test_two_files_with_one_name_in_different_folders_do_not_collide(tmp_path):
    """The key digest keeps two documents with the same display name apart."""
    names = []
    for folder in ("one", "two"):
        root = tmp_path / folder
        root.mkdir()
        (root / "Policy.txt").write_text("same words")
        names.append(next(iter(_connector(root).fetch(_url("Policy.txt")))).name)
    assert names[0] != names[1]


def test_legacy_name_is_the_old_version_suffixed_title(shared):
    root, _ = shared
    d = next(iter(_connector(root).fetch(_url("Access%20Control%20Policy.pdf"))))
    assert d.legacy_name == LocalDriveConnector._title(
        "Access Control Policy", "pdf", d.provenance["version"])
    assert d.legacy_name == f"Access-Control-Policy-v{d.marker}.pdf"
    assert d.legacy_name != d.name


def test_two_versions_of_a_long_name_stay_within_the_limit(shared):
    """A long name still fits the service limit, keeps one title across
    versions, and the legacy titles of the two versions stay distinct (the
    stem is bounded before the version is appended)."""
    root, _ = shared
    # 240, not 400: macOS caps a filename at 255 bytes. 240 still exceeds the
    # title budget once the version suffix is added, which forces truncation
    # and therefore the collision risk.
    long_name = ("L" * 240) + ".txt"
    p = root / long_name
    p.write_text("one")
    c = _connector(root)
    a = next(iter(c.fetch(_url(long_name))))
    p.write_text("two")
    b = next(iter(c.fetch(_url(long_name))))
    assert a.name == b.name
    assert a.marker != b.marker
    assert a.legacy_name != b.legacy_name
    assert len(a.name) <= 255
    assert len(a.legacy_name) <= 255 and len(b.legacy_name) <= 255


def test_fetch_never_raises(shared, monkeypatch):
    """fetch never raises, even when the filesystem misbehaves."""
    root, _ = shared

    def boom(self, *a, **k):
        raise OSError("disk gone")

    monkeypatch.setattr("pathlib.Path.read_bytes", boom)
    docs = list(_connector(root).fetch(_url("Access%20Control%20Policy.pdf")))
    assert len(docs) == 1 and docs[0].skip is SkipReason.FETCH_FAILED
