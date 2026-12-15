"""Jira connector tests. Offline fixtures mirror real /rest/api/3 responses."""

import io
import os

import pypdf
import pytest

from assurance.config import ConfigError
from assurance.connectors.atlassian import NotVisible
from assurance.connectors.jira import (
    JiraConnector,
    JiraSettings,
    _composed_title,
    _legacy_composed_title,
)
from assurance.core import Probe, SkipReason, stable_title

SITE = "https://example.atlassian.net"
HOST = "example.atlassian.net"


def _title(key: str, fields: dict) -> str:
    return _composed_title(HOST, key, fields)


def _att_title(stem: str, ext: str, att_id: str) -> str:
    return stable_title(stem, ext, f"jira:{HOST}:attachment:{att_id}")


def _pdf_text(data: bytes) -> str:
    """Text re-extracted from generated PDF bytes.

    pypdf is imported at module scope, not via importorskip, so a missing
    extractor fails the tests rather than skipping them. It is a declared
    dev dependency, so absence is a broken environment.
    """
    return "\n".join(
        page.extract_text() for page in pypdf.PdfReader(io.BytesIO(data)).pages
    )


def _connector(**overrides) -> JiraConnector:
    return JiraConnector(JiraSettings(site=SITE, email="a@b.c", token="tok", **overrides))


#: the response shape the Jira Cloud REST API returns, trimmed
ISSUE = {
    "key": "KAN-1",
    "fields": {
        "summary": "Q2 2026 privileged access review",
        "issuetype": {"name": "Task"},
        "status": {"name": "Done"},
        "resolution": {"name": "Done"},
        "assignee": None,
        "reporter": {"displayName": "Alex Compliance"},
        "created": "2026-08-27T21:54:01.000-0700",
        "updated": "2026-08-27T21:54:12.509-0700",
        "resolutiondate": "2026-08-27T21:54:12.000-0700",
        "attachment": [],
    },
    "renderedFields": {
        "description": "<p>Quarterly review of privileged access to production "
        "systems, per the Access Control Policy.</p>"
    },
}


class FakeHttp:
    def __init__(self, issue=ISSUE, blobs=None, fail=None):
        self.issue, self.blobs, self.fail = issue, blobs or {}, fail

    def get_json(self, path):
        if self.fail:
            raise self.fail
        return self.issue

    def get_bytes(self, url, accept="*/*", max_bytes=None):
        return self.blobs[url]


class TestMatches:
    @pytest.mark.parametrize(
        "url",
        [
            f"{SITE}/browse/KAN-1",
            f"{SITE}/browse/KAN-1?focusedCommentId=2",
            f"{SITE}/jira/software/projects/KAN/boards/1?selectedIssue=KAN-2",
            f"{SITE}/jira/software/projects/KAN/list?jql=project%20%3D%20KAN",
        ],
    )
    def test_recognises_jira_links(self, url):
        assert _connector().matches(url)

    @pytest.mark.parametrize(
        "url",
        [
            f"{SITE}/wiki/spaces/K/pages/1/T",  # confluence on the same host
            "https://other.atlassian.net/browse/KAN-1",
            f"{SITE}/",
            "s3://bucket/key",
        ],
    )
    def test_rejects_everything_else(self, url):
        assert not _connector().matches(url)

    def test_disjoint_with_confluence_on_the_same_host(self, monkeypatch):
        """Both products share a host; exactly one connector claims each link."""
        monkeypatch.setenv("T", "x")
        from assurance.connectors import build

        pair = build({
            "confluence": {"site": SITE, "email": "a@b.c", "token": "env:T"},
            "jira": {"site": SITE, "email": "a@b.c", "token": "env:T"},
        })
        for url, expected in [
            (f"{SITE}/wiki/spaces/K/pages/100001/Policy", "confluence"),
            (f"{SITE}/browse/KAN-1", "jira"),
            (f"{SITE}/jira/software/projects/KAN/boards/1?selectedIssue=KAN-2", "jira"),
        ]:
            claims = [c.id for c in pair if c.matches(url)]
            assert claims == [expected], (url, claims)


class TestIssueKey:
    @pytest.mark.parametrize(
        "url,key",
        [
            (f"{SITE}/browse/KAN-1", "KAN-1"),
            (f"{SITE}/browse/SEC2-123?focusedCommentId=1", "SEC2-123"),
            (f"{SITE}/jira/software/projects/KAN/boards/1?selectedIssue=KAN-42", "KAN-42"),
        ],
    )
    def test_extracts_the_key(self, url, key):
        assert JiraConnector._issue_key(url) == key

    def test_project_list_url_has_no_issue(self):
        url = f"{SITE}/jira/software/projects/KAN/list?jql=project%20%3D%20KAN"
        assert JiraConnector._issue_key(url) is None

    def test_no_key_becomes_unsupported_link_skip(self):
        c = _connector()
        docs = list(c.fetch(f"{SITE}/jira/software/projects/KAN/list"))
        assert [d.skip for d in docs] == [SkipReason.UNSUPPORTED_LINK]


class TestFetch:
    def test_issue_becomes_a_composed_pdf_document(self):
        c = _connector()
        c._http = FakeHttp()
        docs = list(c.fetch(f"{SITE}/browse/KAN-1"))
        assert len(docs) == 1 and docs[0].accepted
        d = docs[0]
        assert d.content.startswith(b"%PDF-")
        body = _pdf_text(d.content)
        # status/resolution/dates must survive the PDF round-trip. A PDF that renders but drops
        # the table body would pass a magic-bytes check and still be useless.
        for needle in ("KAN-1", "Done", "2026-08-27T21:54:01.000-0700",
                       "Quarterly review of privileged access"):
            assert needle in body, needle
        assert d.name == stable_title(
            "KAN-1-Q2-2026-privileged-access-review", "pdf",
            f"jira:{HOST}:issue:KAN-1")
        assert d.name == "KAN-1-Q2-2026-privileged-access-review-ec4ef5c8.pdf"
        assert d.key == f"jira:{HOST}:issue:KAN-1"
        assert d.marker == "20260827215412"
        assert d.provenance["issue_key"] == "KAN-1"
        assert d.provenance["status"] == "Done"

    def test_same_issue_state_yields_identical_bytes(self):
        c = _connector()
        c._http = FakeHttp()
        a = next(iter(c.fetch(f"{SITE}/browse/KAN-1"))).content
        b = next(iter(c.fetch(f"{SITE}/browse/KAN-1"))).content
        assert a == b  # provenance may differ (retrieved_at); bytes must not

    def test_updated_timestamp_is_the_marker_not_the_title(self):
        import copy

        c = _connector()
        c._http = FakeHttp()
        older = next(iter(c.fetch(f"{SITE}/browse/KAN-1")))
        newer_issue = copy.deepcopy(ISSUE)
        newer_issue["fields"]["updated"] = "2026-09-01T10:00:00.000-0700"
        c._http = FakeHttp(issue=newer_issue)
        newer = next(iter(c.fetch(f"{SITE}/browse/KAN-1")))
        assert newer.name == older.name, "one issue must keep one evidence id"
        assert (older.marker, newer.marker) == ("20260827215412", "20260901100000")

    def test_updated_alone_does_not_change_the_bytes(self):
        """Jira bumps ``updated`` on every comment or transition. That is
        the marker, so it must not also be rendered."""
        import copy

        c = _connector()
        c._http = FakeHttp()
        markup = c._compose("KAN-1", ISSUE["fields"], "")
        assert "Updated" not in markup
        assert ISSUE["fields"]["updated"] not in markup
        bumped = copy.deepcopy(ISSUE)
        bumped["fields"]["updated"] = "2026-09-01T10:00:00.000-0700"
        assert c._compose("KAN-1", bumped["fields"], "") == markup

    def test_two_issues_with_one_summary_get_different_names(self):
        import copy

        other = copy.deepcopy(ISSUE)
        other["key"] = "KAN-2"
        c = _connector()
        c._http = FakeHttp()
        a = next(iter(c.fetch(f"{SITE}/browse/KAN-1")))
        c._http = FakeHttp(issue=other)
        b = next(iter(c.fetch(f"{SITE}/browse/KAN-2")))
        assert a.name != b.name and a.key != b.key

    def test_legacy_name_is_the_old_version_in_title(self):
        c = _connector()
        c._http = FakeHttp()
        d = next(iter(c.fetch(f"{SITE}/browse/KAN-1")))
        assert d.legacy_name == (
            "KAN-1-Q2-2026-privileged-access-review-u20260827215412.pdf")
        assert d.legacy_name == _legacy_composed_title("KAN-1", ISSUE["fields"])

    def test_not_visible_maps_to_the_ambiguous_skip(self):
        c = _connector()
        c._http = FakeHttp(fail=NotVisible("x"))
        docs = list(c.fetch(f"{SITE}/browse/KAN-9"))
        assert [d.skip for d in docs] == [SkipReason.NOT_FOUND_OR_NO_ACCESS]

    def test_other_failures_map_to_fetch_failed(self):
        c = _connector()
        c._http = FakeHttp(fail=RuntimeError("boom"))
        docs = list(c.fetch(f"{SITE}/browse/KAN-9"))
        assert [d.skip for d in docs] == [SkipReason.FETCH_FAILED]

    def test_malformed_response_degrades_to_a_skip_not_an_exception(self):
        # fetch() must never raise (Connector contract): a 200 whose body is
        # missing expected fields is an unreadable document, not a crash
        c = _connector()
        c._http = FakeHttp(issue={"fields": {}})  # no "key"
        docs = list(c.fetch(f"{SITE}/browse/KAN-1"))
        assert [d.skip for d in docs] == [SkipReason.FETCH_FAILED]
        assert docs[0].provenance["issue_key"] == "KAN-1"

    def test_mid_stream_failure_yields_one_result_not_both(self):
        # a failure after the composed doc would double-report the issue as
        # accepted AND failed if documents streamed lazily
        import copy

        issue = copy.deepcopy(ISSUE)
        issue["fields"]["attachment"] = None  # valid fetch, breaks iteration
        issue["fields"]["attachment"] = [42]  # non-dict entry -> AttributeError
        c = _connector()
        c._http = FakeHttp(issue=issue)
        docs = list(c.fetch(f"{SITE}/browse/KAN-1"))
        assert [d.skip for d in docs] == [SkipReason.FETCH_FAILED]
        assert len(docs) == 1

    def test_attachment_is_fetched_and_gated(self):
        import copy

        issue = copy.deepcopy(ISSUE)
        issue["fields"]["attachment"] = [
            {"id": "10000", "filename": "signoff.pdf", "mimeType": "application/pdf",
             "size": 412, "content": f"{SITE}/rest/api/3/attachment/content/10000"},
            {"id": "10001", "filename": "malware.exe", "mimeType": "application/x-dosexec",
             "size": 10, "content": f"{SITE}/rest/api/3/attachment/content/10001"},
        ]
        c = _connector()
        c._http = FakeHttp(
            issue=issue,
            blobs={f"{SITE}/rest/api/3/attachment/content/10000": b"%PDF-fake"},
        )
        docs = list(c.fetch(f"{SITE}/browse/KAN-2"))
        by_name = {d.name: d for d in docs}
        signoff = by_name[_att_title("signoff", "pdf", "10000")]
        assert signoff.name.startswith("signoff-") and signoff.name.endswith(".pdf")
        assert signoff.accepted
        assert signoff.content == b"%PDF-fake"
        assert signoff.key == f"jira:{HOST}:attachment:10000"
        assert signoff.marker == "10000"
        assert signoff.legacy_name == "signoff.pdf"
        # a skip keeps the filename title
        assert by_name["malware.txt"].skip is SkipReason.DISALLOWED_TYPE

    def test_two_attachments_with_one_filename_get_different_names(self):
        import copy

        issue = copy.deepcopy(ISSUE)
        issue["fields"]["attachment"] = [
            {"id": i, "filename": "signoff.pdf", "mimeType": "application/pdf",
             "size": 4, "content": f"{SITE}/att/{i}"}
            for i in ("10000", "10001")
        ]
        c = _connector()
        c._http = FakeHttp(issue=issue, blobs={
            f"{SITE}/att/10000": b"%PDF-a", f"{SITE}/att/10001": b"%PDF-b"})
        atts = [d for d in c.fetch(f"{SITE}/browse/KAN-1")
                if "attachment_of_issue" in d.provenance]
        assert len({d.name for d in atts}) == 2
        assert {d.legacy_name for d in atts} == {"signoff.pdf"}

    def test_long_summary_keeps_the_updated_stamp(self):
        import copy

        issue = copy.deepcopy(ISSUE)
        issue["fields"]["summary"] = "x" * 400
        c = _connector()
        c._http = FakeHttp(issue=issue)
        d = next(iter(c.fetch(f"{SITE}/browse/KAN-1")))
        assert d.name.endswith("-ec4ef5c8.pdf") and len(d.name) <= 255
        assert d.marker == "20260827215412"


class TestFromConfig:
    def test_literal_token_is_refused(self):
        with pytest.raises(ConfigError):
            JiraConnector.from_config(
                {"site": SITE, "email": "a@b.c", "token": "literal-token"}
            )

    def test_unknown_setting_is_reported(self, monkeypatch):
        monkeypatch.setenv("T", "x")
        with pytest.raises(ConfigError) as e:
            JiraConnector.from_config(
                {"site": SITE, "email": "a@b.c", "token": "env:T",
                 "include_descendants": True}  # confluence setting, not jira
            )
        assert "include_descendants" in str(e.value)


# --------------------------------------------------------------------------
# Live tests — same Atlassian site/token as the Confluence live tests.
# --------------------------------------------------------------------------

LIVE_VARS = ("CONFLUENCE_SITE", "CONFLUENCE_EMAIL", "CONFLUENCE_TOKEN",
             "JIRA_TEST_ISSUE_KEY")
live = pytest.mark.skipif(
    not all(os.environ.get(v) for v in LIVE_VARS),
    reason=f"set {', '.join(LIVE_VARS)} to run live Jira tests",
)


@pytest.fixture
def live_connector():
    return JiraConnector.from_config({
        "site": os.environ["CONFLUENCE_SITE"],
        "email": os.environ["CONFLUENCE_EMAIL"],
        "token": "env:CONFLUENCE_TOKEN",
    })


@live
class TestLive:
    def test_issue_round_trip(self, live_connector):
        key = os.environ["JIRA_TEST_ISSUE_KEY"]
        url = f"{os.environ['CONFLUENCE_SITE']}/browse/{key}"
        docs = list(live_connector.fetch(url))
        issue_docs = [d for d in docs if d.accepted and d.mime == "application/pdf"
                      and d.name.startswith(key)]
        assert issue_docs, [(d.name, d.skip) for d in docs]
        d = issue_docs[0]
        assert d.content.startswith(b"%PDF-")
        assert key in _pdf_text(d.content)
        assert d.name.startswith(key) and d.marker and d.marker.startswith("2")

    def test_two_fetches_yield_identical_bytes(self, live_connector):
        key = os.environ["JIRA_TEST_ISSUE_KEY"]
        url = f"{os.environ['CONFLUENCE_SITE']}/browse/{key}"
        a = next(d for d in live_connector.fetch(url) if d.accepted).content
        b = next(d for d in live_connector.fetch(url) if d.accepted).content
        assert a == b

    @pytest.mark.skipif(not os.environ.get("JIRA_TEST_ATTACHMENT_ISSUE_KEY"),
                        reason="set JIRA_TEST_ATTACHMENT_ISSUE_KEY")
    def test_attachment_downloads(self, live_connector):
        key = os.environ["JIRA_TEST_ATTACHMENT_ISSUE_KEY"]
        url = f"{os.environ['CONFLUENCE_SITE']}/browse/{key}"
        docs = list(live_connector.fetch(url))
        pdfs = [d for d in docs
                if d.accepted and "attachment_of_issue" in d.provenance
                and d.mime == "application/pdf"]
        assert pdfs and pdfs[0].content.startswith(b"%PDF-")

    def test_missing_issue_is_the_ambiguous_skip(self, live_connector):
        url = f"{os.environ['CONFLUENCE_SITE']}/browse/KAN-99999"
        docs = list(live_connector.fetch(url))
        assert [d.skip for d in docs] == [SkipReason.NOT_FOUND_OR_NO_ACCESS]



class TestSizeGate:
    def test_oversized_composed_document_is_a_too_large_skip(self):
        import copy

        from assurance.core import MAX_EVIDENCE_BYTES

        issue = copy.deepcopy(ISSUE)
        c = _connector()
        c._http = FakeHttp(issue=issue)
        big = "x" * (MAX_EVIDENCE_BYTES + 1)
        issue["renderedFields"]["description"] = big
        docs = list(c.fetch(f"{SITE}/browse/KAN-1"))
        assert [d.skip for d in docs] == [SkipReason.TOO_LARGE]
        assert docs[0].content is None  # a rejection carries no bytes

    def test_an_oversized_body_still_yields_the_attachments(self):
        """The size gate rejects the body it measured, not the whole issue:
        the attachments still come through.

        Pinned because the gate is an early branch: an over-eager ``return``
        would exit the generator before the attachment loop, and nothing else
        in the suite covers oversized-and-attached.
        """
        import copy

        from assurance.core import MAX_EVIDENCE_BYTES

        issue = copy.deepcopy(ISSUE)
        issue["renderedFields"]["description"] = "x" * (MAX_EVIDENCE_BYTES + 1)
        issue["fields"]["attachment"] = [
            {"id": "10000", "filename": "signoff.pdf", "mimeType": "application/pdf",
             "size": 412, "content": f"{SITE}/rest/api/3/attachment/content/10000"},
        ]
        c = _connector()
        c._http = FakeHttp(
            issue=issue,
            blobs={f"{SITE}/rest/api/3/attachment/content/10000": b"%PDF-fake"},
        )

        docs = list(c.fetch(f"{SITE}/browse/KAN-1"))

        by_name = {d.name: d for d in docs}
        assert by_name[_title("KAN-1", issue["fields"])].skip \
            is SkipReason.TOO_LARGE
        signoff = by_name[_att_title("signoff", "pdf", "10000")]
        assert signoff.accepted, \
            "the oversized body must not suppress the attachments"
        assert signoff.content == b"%PDF-fake"

    def test_a_render_failure_also_yields_the_attachments(self):
        """Same property on the sibling branch: whichever way the body fails,
        the attachments are still collected."""
        import copy

        issue = copy.deepcopy(ISSUE)
        issue["fields"]["attachment"] = [
            {"id": "10000", "filename": "signoff.pdf", "mimeType": "application/pdf",
             "size": 412, "content": f"{SITE}/rest/api/3/attachment/content/10000"},
        ]
        c = _connector()
        c._http = FakeHttp(
            issue=issue,
            blobs={f"{SITE}/rest/api/3/attachment/content/10000": b"%PDF-fake"},
        )
        import assurance.connectors.jira as jira_mod

        def boom(_markup):
            raise jira_mod.PdfRenderError("no font")

        original, jira_mod.html_to_pdf = jira_mod.html_to_pdf, boom
        try:
            docs = list(c.fetch(f"{SITE}/browse/KAN-1"))
        finally:
            jira_mod.html_to_pdf = original

        by_name = {d.name: d for d in docs}
        assert by_name[_title("KAN-1", issue["fields"])].skip \
            is SkipReason.FETCH_FAILED
        assert by_name[_att_title("signoff", "pdf", "10000")].accepted



class TestProbe:
    """probe() settles a repeated link by evidence-id lookup instead of a
    fetch. That only works while probe and fetch derive the same titles and
    markers: a drifted probe never matches an uploaded id and everything
    re-fetches forever with no error to notice."""

    ATTACHED = {
        **ISSUE,
        "fields": {**ISSUE["fields"], "attachment": [{
            "id": "10001", "filename": "access-review-q2-2026.pdf",
            "size": 4, "mimeType": "application/pdf",
            "content": f"{SITE}/att/10001",
        }]},
    }

    def test_probe_equals_fetch_titles_and_markers(self):
        c = _connector(include_attachments=True)
        c._http = FakeHttp(issue=self.ATTACHED, blobs={f"{SITE}/att/10001": b"%PDF-x"})

        probed = c.probe(f"{SITE}/browse/KAN-1")
        fetched = [Probe(d.name, d.marker, legacy=d.legacy_name)
                   for d in c.fetch(f"{SITE}/browse/KAN-1") if d.accepted]
        assert all(isinstance(p, Probe) for p in probed)
        assert len(fetched) == 2
        assert sorted(probed, key=lambda p: p.title) == \
            sorted(fetched, key=lambda p: p.title)

    def test_probe_reads_metadata_only(self):
        """No rendered body, no attachment bytes: one fields-limited read."""
        calls = []

        class Recording(FakeHttp):
            def get_json(self, path):
                calls.append(path)
                return super().get_json(path)

            def get_bytes(self, url, accept="*/*", max_bytes=None):
                raise AssertionError(f"probe fetched content: {url}")

        c = _connector(include_attachments=True)
        c._http = Recording(issue=self.ATTACHED)
        assert c.probe(f"{SITE}/browse/KAN-1")
        assert len(calls) == 1
        assert "renderedFields" not in calls[0] and "description" not in calls[0]

    def test_probe_excludes_attachments_when_fetch_would(self):
        c = _connector(include_attachments=False)
        c._http = FakeHttp()
        assert c.probe(f"{SITE}/browse/KAN-1") == [
            Probe(d.name, d.marker, legacy=d.legacy_name) for d in c.fetch(f"{SITE}/browse/KAN-1")]

    def test_probe_is_none_for_a_url_without_an_issue_key(self):
        c = _connector()
        c._http = FakeHttp()
        assert c.probe(f"{SITE}/jira/software/projects/KAN/list") is None

    def test_probe_is_none_on_any_http_failure(self):
        c = _connector()
        c._http = FakeHttp(fail=RuntimeError("boom"))
        assert c.probe(f"{SITE}/browse/KAN-1") is None

    def test_probe_is_none_on_a_malformed_response(self):
        c = _connector()
        c._http = FakeHttp(issue={"fields": {"attachment": [42]}})
        assert c.probe(f"{SITE}/browse/KAN-1") is None



class TestComposedTitleBytes:
    """The legacy composed title is how the bridge finds the item an issue
    had under the version-in-title scheme. A refactor that dropped
    `summary[:140]` would change it for every issue with a summary over 140
    characters, and those items would never be retired.

    Pinned as exact bytes because a property assertion (distinct, ends with
    the stamp, <= 255) passes under both formulations.
    """

    # 181 characters: past the 140-character bound, which is where the two
    # formulations diverge.
    LONG_SUMMARY = (
        "Quarterly access review of production IAM roles and service accounts "
        "across all business units, including evidence of manager approval, "
        "revocation of stale credentials, and sign-off"
    )
    FIELDS = {"summary": LONG_SUMMARY, "updated": "2026-08-28T11:22:33.123+0000"}

    def test_a_long_summary_composes_these_exact_bytes(self):
        assert len(self.LONG_SUMMARY) == 181, "input must exceed the 140 bound"
        assert _legacy_composed_title("SEC-1234", self.FIELDS) == (
            "SEC-1234-Quarterly-access-review-of-production-IAM-roles-and-"
            "service-accounts-across-all-business-units-including-evidence-"
            "of-manager-approval-revo-u20260828112233.pdf"
        )

    def test_the_summary_is_bounded_at_140_characters(self):
        """The bound, stated independently of the exact bytes above."""
        title = _legacy_composed_title("SEC-1234", self.FIELDS)
        assert title.startswith("SEC-1234-")
        assert title.endswith("-u20260828112233.pdf")
        stem = title[len("SEC-1234-"):-len("-u20260828112233.pdf")]
        assert len(stem) <= 140

    def test_the_version_stamp_survives_a_pathological_summary(self):
        a = _legacy_composed_title("SEC-1", {"summary": "x" * 500, "updated": "2026-01-01T00:00:00.000+0000"})
        b = _legacy_composed_title("SEC-1", {"summary": "x" * 500, "updated": "2026-01-02T00:00:00.000+0000"})
        assert a != b, "two states of one issue collapsed onto one evidence id"
        assert len(a) <= 255 and a.endswith(".pdf")

    def test_the_stable_title_bounds_the_summary_and_keeps_the_digest(self):
        title = _title("SEC-1234", self.FIELDS)
        digest = stable_title("x", "pdf", f"jira:{HOST}:issue:SEC-1234")[2:]
        assert title.startswith("SEC-1234-Quarterly-access-review")
        assert title.endswith(digest)
        assert title == _title("SEC-1234", {**self.FIELDS, "updated": "2027-01-01"})
        assert len(title[len("SEC-1234-"):-len(digest)]) <= 140
