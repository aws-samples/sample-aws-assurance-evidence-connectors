"""Bridge tests with a fake Assurance and a fake connector, no network.

The fake keeps evidence the way the service does: one item per evidence id,
a version counter, the latest description, and control links that carry over
to every new version.
"""

import json
from typing import Iterable

import pytest

from assurance.assurance import CommentRecord, compose_description, parse_marker
from assurance.bridge import extract_links, run
from assurance.config import Config, RunOptions, Selection, Target
from assurance.core import ControlRef, Document, Probe, SkipReason

ARN = (
    "arn:aws:assurance:us-west-2:111122223333:environment/"
    "1e1a4d3c-0000-4000-8000-abcdefabcdef"
)
URL = "https://x.example/wiki/pages/1"
OTHER_URL = "https://x.example/wiki/pages/2"


class TestExtractLinks:
    def test_finds_urls_in_prose(self):
        text = "Evidence here: https://x.atlassian.net/wiki/pages/1 and done."
        assert extract_links(text) == ["https://x.atlassian.net/wiki/pages/1"]

    def test_strips_trailing_sentence_punctuation(self):
        assert extract_links("see https://a.example/p.") == ["https://a.example/p"]

    def test_multiple_links(self):
        assert len(extract_links("https://a.example/1 https://a.example/2")) == 2

    @pytest.mark.parametrize("text", ["", "no links here", None])
    def test_no_links(self, text):
        assert extract_links(text) == []


# --- fakes -------------------------------------------------------------------


class FakeAssurance:
    """Stands in for AssuranceClient, with evidence state like the service."""

    def __init__(self, comments_by_control=None, account="111122223333"):
        self._account = account
        self._comments = comments_by_control or {}
        self.evidence_store = {}  # id -> dict(version, description, linked, content)
        self.uploads = []
        self.assessments = []
        self.framework_assessments = 0
        self.unlinked = []
        self.titles = []
        self.fail_links = False
        self.fail_uploads_for = set()
        self.refuse_auto_link = False
        self.fail_assessment_for = set()
        self.discovery_failures = []
        self.fail_caller_account = None
        self.reads = 0

    # identity / discovery
    def caller_account(self):
        if self.fail_caller_account:
            raise self.fail_caller_account
        return self._account

    def resolve_controls(self, control_ids, control_groups, all_controls):
        return list(control_ids) if control_ids else sorted(self._comments)

    def _records(self, control_ids):
        out = []
        for cid in control_ids:
            for i, text in enumerate(self._comments.get(cid, [])):
                out.append(CommentRecord(ControlRef("AWS:CIS-Security-Controls", "8.1", cid),
                                         f"{cid}-c{i}", text))
        return out

    def comments_for_controls(self, control_ids, max_workers=8):
        return self._records(control_ids), list(self.discovery_failures)

    def comments(self, keys):
        wanted = set(keys)
        return [r for r in self._records(sorted(self._comments))
                if (r.control.control_id, r.comment_id) in wanted], []

    # evidence
    def seed(self, evidence_id, *, marker=None, linked=(), version=1,
             description=None, title="Policy-1a2b3c4d.html"):
        self.evidence_store[evidence_id] = dict(
            version=version, linked=set(linked), title=title,
            description=description if description is not None
            else compose_description(marker, "source=fake"))

    def evidence(self, evidence_id):
        from assurance.assurance import EvidenceState

        self.reads += 1
        e = self.evidence_store.get(evidence_id)
        if e is None:
            return None
        return EvidenceState(evidence_id, e["version"], e.get("title", ""), e["description"],
                             parse_marker(e["description"]), frozenset(e["linked"]))

    def link_evidence(self, evidence_id, controls):
        if self.fail_links:
            raise RuntimeError("UpdateEvidence throttled")
        self.evidence_store[evidence_id]["linked"].update(controls)

    def unlink_evidence(self, evidence_id, controls):
        self.unlinked.append((evidence_id, tuple(controls)))
        self.evidence_store[evidence_id]["linked"].difference_update(controls)

    def set_title(self, evidence_id, title):
        self.titles.append((evidence_id, title))
        self.evidence_store[evidence_id]["title"] = title

    def put_evidence(self, *, content, reference, title, mime, description,
                     controls, evidence_id=None, auto_link=False):
        if title in self.fail_uploads_for:
            raise RuntimeError("boom")
        if auto_link and self.refuse_auto_link:
            from assurance.assurance import AutoLinkRefused
            raise AutoLinkRefused("AccessDeniedException: not available for this account")
        eid = evidence_id or f"assurance://{title}"
        self.uploads.append(dict(title=title, evidence_id=evidence_id, controls=list(controls),
                                 description=description, content=content,
                                 reference=reference, auto_link=auto_link))
        e = self.evidence_store.setdefault(eid, dict(version=0, linked=set(), description=""))
        e["version"] += 1
        e["title"] = title
        e["description"] = description
        if self.fail_links:
            from assurance.assurance import LinkNotAsserted
            raise LinkNotAsserted(eid, e["version"], RuntimeError("UpdateEvidence throttled"))
        e["linked"].update(controls)
        return eid, e["version"]

    # assessment
    def start_assessment(self, control_id, context):
        if control_id in self.fail_assessment_for:
            raise RuntimeError("ThrottlingException")
        self.assessments.append(control_id)
        return f"assessment-{control_id}"

    def start_framework_assessment(self):
        self.framework_assessments += 1
        return "framework-run"

    # helpers for assertions
    def marker(self, evidence_id):
        return parse_marker(self.evidence_store[evidence_id]["description"])


class FakeConnector:
    id = "fake"

    def __init__(self, documents_by_url, probes=None):
        self._docs = documents_by_url
        self._probes = probes or {}
        self.fetches = []

    def matches(self, url):
        return url in self._docs

    def fetch(self, url) -> Iterable[Document]:
        self.fetches.append(url)
        return iter(self._docs[url])

    def probe(self, url):
        return self._probes.get(url)


def _config(**opt):
    return Config(
        target=Target.build(ARN, "proj", "AWS:CIS-Security-Controls", "8.1"),
        selection=Selection.build(all_controls=True),
        options=RunOptions(**opt),
    )


def _doc(name="Policy-1a2b3c4d.html", marker="v1", **kw):
    kw.setdefault("content", b"<p>policy</p>")
    kw.setdefault("key", "fake:policy")
    return Document(name=name, mime="text/html", marker=marker, **kw)


EID = "assurance://doc-1a2b3c4d.html"


# --- sweep ---------------------------------------------------------------------


class TestSweepNewDocument:
    def test_uploads_links_and_assesses(self):
        a = FakeAssurance({"5.1": [f"see {URL}"]})
        report = run(_config(), a, [FakeConnector({URL: [_doc()]})])

        assert [u["evidence_id"] for u in a.uploads] == [None]  # first upload
        assert a.evidence_store[EID]["linked"] == {"5.1"}
        assert a.marker(EID) == "v1"
        assert a.assessments == ["5.1"]
        assert not report.errors

    def test_marker_leads_the_description(self):
        a = FakeAssurance({"5.1": [URL]})
        run(_config(assess=False), a, [FakeConnector({URL: [_doc()]})])
        description = a.uploads[0]["description"]
        assert description == "marker=v1"  # the fake document has no provenance
        assert len(description) <= 1024

    def test_one_url_in_several_controls_is_fetched_and_uploaded_once(self):
        a = FakeAssurance({"5.1": [URL], "8.24": [URL, URL]})
        connector = FakeConnector({URL: [_doc()]})
        run(_config(), a, [connector])
        assert connector.fetches == [URL]
        assert len(a.uploads) == 1
        assert a.evidence_store[EID]["linked"] == {"5.1", "8.24"}
        assert a.assessments == ["5.1", "8.24"]


class TestSweepUnchanged:
    def test_same_marker_uploads_nothing_and_assesses_nothing(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        report = run(_config(), a, [FakeConnector({URL: [_doc()]})])
        assert a.uploads == []
        assert a.assessments == []
        assert report.refreshed == 1

    def test_probe_match_settles_without_fetching(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        connector = FakeConnector({URL: [_doc()]},
                                  probes={URL: [Probe("Policy-1a2b3c4d.html", "v1")]})
        run(_config(), a, [connector])
        assert connector.fetches == []
        assert a.uploads == [] and a.assessments == []

    def test_probe_mismatch_fetches(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        connector = FakeConnector({URL: [_doc(marker="v2")]},
                                  probes={URL: [Probe("Policy-1a2b3c4d.html", "v2")]})
        run(_config(), a, [connector])
        assert connector.fetches == [URL]
        assert a.uploads[0]["evidence_id"] == EID

    def test_new_link_to_unchanged_document_links_and_assesses_only_that_control(self):
        a = FakeAssurance({"5.1": [URL], "8.24": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        report = run(_config(), a, [FakeConnector({URL: [_doc()]})])
        assert a.uploads == []
        assert a.evidence_store[EID]["linked"] == {"5.1", "8.24"}
        assert a.assessments == ["8.24"]
        assert report.items[0].linked == ("8.24",)


class TestSweepChanged:
    def test_changed_marker_uploads_a_new_version_of_the_same_item(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"}, version=3)
        report = run(_config(), a, [FakeConnector({URL: [_doc(marker="v2")]})])
        assert a.uploads[0]["evidence_id"] == EID
        assert a.evidence_store[EID]["version"] == 4
        assert a.marker(EID) == "v2"
        assert report.versioned == 1

    def test_every_linked_control_is_assessed_not_only_the_commented_one(self):
        # 8.24 and 9.1 were linked in the console, not by comment.
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1", "8.24", "9.1"})
        run(_config(), a, [FakeConnector({URL: [_doc(marker="v2")]})])
        assert a.assessments == ["5.1", "8.24", "9.1"]
        assert a.uploads[0]["controls"] == []  # links carry over, none re-sent

    def test_missing_marker_counts_as_changed(self):
        # Edited by a customer, or uploaded before markers existed.
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, linked={"5.1"}, description="customer notes")
        run(_config(), a, [FakeConnector({URL: [_doc()]})])
        assert a.uploads[0]["evidence_id"] == EID
        assert a.assessments == ["5.1"]


class TestAssessmentStarts:
    def test_failed_start_is_reported_and_not_retried_by_the_next_sweep(self):
        # Once accepted, the Evaluator Invoker retries a run; a start that is
        # rejected is reported in the run's errors.
        a = FakeAssurance({"5.1": [URL], "8.24": [URL]})
        a.fail_assessment_for = {"8.24"}
        connector = FakeConnector({URL: [_doc()]})
        report = run(_config(), a, [connector])
        assert a.assessments == ["5.1"]
        assert "StartAssessment(8.24)" in report.errors[0]

        a.fail_assessment_for = set()
        a.assessments.clear()
        run(_config(), a, [connector])
        assert len(a.uploads) == 1 and a.assessments == []

    def test_assess_all_makes_one_framework_call(self):
        a = FakeAssurance({"5.1": [URL], "8.24": [OTHER_URL]})
        docs = {URL: [_doc()], OTHER_URL: [_doc("Other-99999999.html", key="fake:other")]}
        report = run(_config(), a, [FakeConnector(docs)], assess_all=True)
        assert a.framework_assessments == 1 and a.assessments == []
        assert report.assessments == {"*": "framework-run"}

    def test_failed_framework_start_is_reported(self):
        a = FakeAssurance({"5.1": [URL]})

        def boom():
            raise RuntimeError("ThrottlingException")

        a.start_framework_assessment = boom
        report = run(_config(), a, [FakeConnector({URL: [_doc()]})], assess_all=True)
        assert "StartAssessment(framework)" in report.errors[0]


class TestFailedLink:
    def test_new_version_assesses_only_controls_whose_link_carried_over(self):
        a = FakeAssurance({"5.1": [URL], "8.24": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        a.fail_links = True
        report = run(_config(), a, [FakeConnector({URL: [_doc(marker="v2")]})])
        assert "UpdateEvidence" in report.items[0].error
        assert a.assessments == ["5.1"]  # 8.24's link failed

        a.fail_links = False
        a.assessments.clear()
        run(_config(), a, [FakeConnector({URL: [_doc(marker="v2")]})])
        assert len(a.uploads) == 1  # marker unchanged: no second upload
        assert a.evidence_store[EID]["linked"] == {"5.1", "8.24"}
        assert a.assessments == ["8.24"]

    def test_failed_link_on_first_upload_keeps_the_legacy_item_linked(self):
        legacy = "assurance://Policy-v1-abc.html"
        a = FakeAssurance({"5.1": [URL]})
        a.seed(legacy, linked={"5.1", "9.1"})
        a.fail_links = True
        run(_config(), a, [FakeConnector({URL: [_doc(legacy_name="Policy-v1-abc.html")]})])
        assert a.unlinked == [] and a.evidence_store[legacy]["linked"] == {"5.1", "9.1"}
        assert a.assessments == []


class TestLegacyRetirementCompletesLater:
    LEGACY = "assurance://Policy-v1-abc.html"

    def test_a_failed_first_move_completes_on_the_next_run(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(self.LEGACY, linked={"5.1", "9.1"})
        connector = FakeConnector({URL: [_doc(legacy_name="Policy-v1-abc.html")]})
        a.fail_links = True
        run(_config(), a, [connector])
        assert a.evidence_store[self.LEGACY]["linked"] == {"5.1", "9.1"}

        a.fail_links = False
        run(_config(), a, [connector])
        assert a.evidence_store[EID]["linked"] == {"5.1", "9.1"}
        assert a.evidence_store[self.LEGACY]["linked"] == set()
        assert sorted(a.assessments) == ["5.1", "9.1"]

    def test_probe_path_retires_without_fetching(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        a.seed(self.LEGACY, linked={"5.1", "9.1"})
        connector = FakeConnector({URL: [_doc()]}, probes={
            URL: [Probe("Policy-1a2b3c4d.html", "v1", legacy="Policy-v1-abc.html")]})
        run(_config(), a, [connector])
        assert connector.fetches == []
        assert a.evidence_store[EID]["linked"] == {"5.1", "9.1"}
        assert a.unlinked == [(self.LEGACY, ("5.1", "9.1"))]
        assert a.assessments == ["9.1"]  # only the control that gained the document

    def test_an_already_retired_item_costs_one_read_and_no_write(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        a.seed(self.LEGACY, linked=set())
        connector = FakeConnector({URL: [_doc(legacy_name="Policy-v1-abc.html")]})
        run(_config(), a, [connector])
        assert a.unlinked == [] and a.uploads == [] and a.assessments == []

    def test_a_failed_unlink_keeps_both_linked_and_retries(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        a.seed(self.LEGACY, linked={"5.1"})

        def no_unlink(evidence_id, controls):
            raise RuntimeError("throttled")

        a.unlink_evidence = no_unlink
        connector = FakeConnector({URL: [_doc(legacy_name="Policy-v1-abc.html")]})
        report = run(_config(), a, [connector])
        assert not report.errors  # logged, not a run error
        assert a.evidence_store[self.LEGACY]["linked"] == {"5.1"}


class TestLegacyMigration:
    def test_first_upload_adopts_and_retires_the_legacy_item(self):
        legacy = "assurance://Policy-v1-abc.html"
        a = FakeAssurance({"5.1": [URL]})
        a.seed(legacy, linked={"5.1", "9.1"})
        run(_config(), a, [FakeConnector({URL: [_doc(legacy_name="Policy-v1-abc.html")]})])
        assert a.evidence_store[EID]["linked"] == {"5.1", "9.1"}
        assert a.unlinked == [(legacy, ("5.1", "9.1"))]
        assert sorted(a.assessments) == ["5.1", "9.1"]

    def test_no_legacy_item_is_a_plain_first_upload(self):
        a = FakeAssurance({"5.1": [URL]})
        run(_config(), a, [FakeConnector({URL: [_doc(legacy_name="gone.html")]})])
        assert a.unlinked == [] and a.evidence_store[EID]["linked"] == {"5.1"}


# --- comment mode --------------------------------------------------------------


class TestCommentMode:
    def test_reads_only_the_named_comment(self):
        a = FakeAssurance({"5.1": [URL], "8.24": [OTHER_URL]})
        connector = FakeConnector({URL: [_doc()], OTHER_URL: [_doc()]})
        run(_config(), a, [connector], comment_keys=[("5.1", "5.1-c0")])
        assert connector.fetches == [URL]
        assert a.assessments == ["5.1"]

    def test_unchanged_and_already_linked_is_still_assessed_on_request(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        run(_config(), a, [FakeConnector({URL: [_doc()]})],
            comment_keys=[("5.1", "5.1-c0")])
        assert a.uploads == [] and a.assessments == ["5.1"]

    def test_comment_without_link_is_reported_and_not_assessed(self):
        a = FakeAssurance({"5.1": ["remember to add the link"]})
        report = run(_config(), a, [FakeConnector({})], comment_keys=[("5.1", "5.1-c0")])
        assert report.items[0].skip is SkipReason.NO_LINK_IN_COMMENT
        assert a.assessments == []


# --- general -------------------------------------------------------------------


class TestGeneral:
    def test_sweep_does_not_report_linkless_comments(self):
        a = FakeAssurance({"5.1": ["no link here"]})
        assert run(_config(), a, [FakeConnector({})]).items == []

    def test_unrecognised_link_is_reported_not_fatal(self):
        a = FakeAssurance({"5.1": ["https://unknown.example/doc"]})
        report = run(_config(), a, [FakeConnector({})])
        assert report.items[0].skip is SkipReason.UNSUPPORTED_LINK

    def test_connector_skip_propagates_and_nothing_is_assessed(self):
        docs = [Document(name="t.html", mime="text/html", skip=SkipReason.UNFILLED_TEMPLATE)]
        a = FakeAssurance({"5.1": [URL]})
        report = run(_config(), a, [FakeConnector({URL: docs})])
        assert report.items[0].skip is SkipReason.UNFILLED_TEMPLATE
        assert a.uploads == [] and a.assessments == []

    def test_one_failing_upload_does_not_stop_the_run(self):
        a = FakeAssurance({"5.1": [URL]})
        a.fail_uploads_for = {"doc-11111111.html"}  # created name-free
        docs = [_doc("A-11111111.html", key="fake:a"), _doc("B-22222222.html", key="fake:b")]
        report = run(_config(), a, [FakeConnector({URL: docs})])
        assert "PutEvidence" in report.items[0].error
        assert report.items[1].uploaded
        assert a.assessments == ["5.1"]

    def test_no_assess_flag_uploads_but_never_assesses(self):
        a = FakeAssurance({"5.1": [URL]})
        report = run(_config(assess=False), a, [FakeConnector({URL: [_doc()]})])
        assert report.uploaded == 1 and a.assessments == []

    def test_dry_run_writes_nothing(self):
        a = FakeAssurance({"5.1": [URL]})
        report = run(_config(dry_run=True), a, [FakeConnector({URL: [_doc()]})])
        assert a.uploads == [] and a.assessments == [] and a.reads == 0
        assert report.uploaded == 0 and report.would_upload == 1

    def test_wrong_account_refuses_before_any_read(self):
        a = FakeAssurance({"5.1": [URL]}, account="444455556666")
        report = run(_config(), a, [FakeConnector({URL: [_doc()]})])
        assert report.items == [] and a.uploads == []
        assert "444455556666" in report.errors[0]

    def test_no_connectors_is_an_explicit_error(self):
        assert "no connectors" in run(_config(), FakeAssurance({"5.1": [URL]}), []).errors[0]

    def test_sts_failure_is_a_clean_error(self):
        a = FakeAssurance({"5.1": [URL]})
        a.fail_caller_account = RuntimeError("ExpiredToken")
        report = run(_config(), a, [FakeConnector({URL: [_doc()]})])
        assert report.items == [] and "ExpiredToken" in report.errors[0]

    def test_discovery_failures_surface_in_report_errors(self):
        a = FakeAssurance({"5.1": [URL]})
        a.discovery_failures = ["ListComments(8.24): ThrottlingException"]
        report = run(_config(), a, [FakeConnector({URL: [_doc()]})])
        assert report.uploaded == 1 and "8.24" in report.errors[0]

    def test_reference_document_uploads_by_reference(self):
        docs = [Document(name="k-12345678.json", mime="application/json",
                         reference="s3://bucket/key", key="s3:k", marker="e1")]
        a = FakeAssurance({"5.1": [URL]})
        run(_config(), a, [FakeConnector({URL: docs})])
        assert a.uploads[0]["reference"] == "s3://bucket/key"
        assert a.uploads[0]["content"] is None

    def test_out_of_time_stops_taking_links_but_still_assesses(self):
        a = FakeAssurance({"5.1": [URL], "8.24": [OTHER_URL]})
        docs = {URL: [_doc()], OTHER_URL: [_doc("Other-99999999.html", key="fake:o")]}
        connector = FakeConnector(docs)
        run(_config(), a, [connector], time_left=lambda: 5.0)
        assert connector.fetches == [URL]  # the first link always runs
        assert a.assessments == ["5.1"]

    def test_report_as_dict_is_json_shaped(self):
        a = FakeAssurance({"5.1": [URL]})
        report = run(_config(), a, [FakeConnector({URL: [_doc()]})])
        out = report.as_dict()
        assert json.dumps(out) and out["uploaded"] == 1


class TestStableIds:
    def test_new_item_is_created_name_free_then_titled(self):
        a = FakeAssurance({"5.1": [URL]})
        run(_config(), a, [FakeConnector({URL: [_doc()]})])
        assert a.uploads[0]["title"] == "doc-1a2b3c4d.html"
        assert a.titles == [(EID, "Policy-1a2b3c4d.html")]
        assert a.evidence_store[EID]["title"] == "Policy-1a2b3c4d.html"

    def test_new_version_keeps_the_readable_title(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        run(_config(), a, [FakeConnector({URL: [_doc(marker="v2")]})])
        assert a.uploads[0]["title"] == "Policy-1a2b3c4d.html"
        assert a.titles == []

    def test_renamed_document_keeps_its_item_and_only_the_title_changes(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        run(_config(), a, [FakeConnector({URL: [_doc("Renamed-1a2b3c4d.html")]})])
        assert a.uploads == [] and a.assessments == []
        assert a.titles == [(EID, "Renamed-1a2b3c4d.html")]

    def test_rename_seen_by_probe_is_followed_without_fetching(self):
        a = FakeAssurance({"5.1": [URL]})
        a.seed(EID, marker="v1", linked={"5.1"})
        connector = FakeConnector({URL: [_doc()]},
                                  probes={URL: [Probe("Renamed-1a2b3c4d.html", "v1")]})
        run(_config(), a, [connector])
        assert connector.fetches == [] and a.titles == [(EID, "Renamed-1a2b3c4d.html")]


# --- source links --------------------------------------------------------------


def _source_config(sources, *, selection=None, framework=True, **opt):
    target = (Target.build(ARN, "proj", "AWS:CIS-Security-Controls", "8.1") if framework
              else Target.build(ARN, "proj"))
    return Config(
        target=target,
        selection=selection,
        options=RunOptions(**opt),
        sources=tuple(sources),
    )


class TestSourceLinks:
    def test_new_document_uploads_with_auto_link(self):
        a = FakeAssurance()
        report = run(_source_config([URL]), a, [FakeConnector({URL: [_doc()]})])
        assert report.uploaded == 1
        assert len(a.uploads) == 1
        assert a.uploads[0]["auto_link"] is True
        assert a.uploads[0]["controls"] == []
        assert report.items[0].control is None
        # a new document has no links until AWS Assurance has analyzed it
        assert report.assessments == {}
        assert a.assessments == []

    def test_unchanged_document_not_uploaded(self):
        a = FakeAssurance()
        a.seed(EID, marker="v1")
        report = run(_source_config([URL]), a, [FakeConnector({URL: [_doc()]})])
        assert report.uploaded == 1
        assert report.refreshed == 1
        assert a.uploads == []
        assert a.assessments == []

    def test_unsupported_link_skipped(self):
        a = FakeAssurance()
        report = run(_source_config(["https://no.example/x"]), a,
                     [FakeConnector({URL: [_doc()]})])
        assert report.skipped == 1
        assert report.items[0].skip is SkipReason.UNSUPPORTED_LINK

    def test_a_link_given_twice_is_collected_once(self):
        a = FakeAssurance()
        connector = FakeConnector({URL: [_doc()]})
        run(_source_config([URL, URL]), a, [connector])
        assert connector.fetches == [URL]
        assert len(a.uploads) == 1

    def test_source_only_run_needs_no_framework_and_reads_no_comments(self):
        a = FakeAssurance(comments_by_control={"5.1": [f"see {OTHER_URL}"]})
        connector = FakeConnector({URL: [_doc()], OTHER_URL: [_doc()]})
        report = run(_source_config([URL], framework=False), a, [connector])
        assert report.errors == []
        assert report.uploaded == 1
        assert connector.fetches == [URL]

    def test_an_empty_list_is_not_an_error(self):
        """A new deployment has no links yet. That run does nothing and
        reports no fault."""
        a = FakeAssurance()
        report = run(_source_config([]), a, [FakeConnector({})])
        assert report.errors == []
        assert report.items == []
        assert a.reads == 0

    def test_comments_without_a_framework_are_refused(self):
        a = FakeAssurance(comments_by_control={"5.1": [f"see {URL}"]})
        report = run(
            _source_config([], selection=Selection.build(all_controls=True),
                           framework=False),
            a, [FakeConnector({URL: [_doc()]})])
        assert len(report.errors) == 1
        assert "framework" in report.errors[0]
        assert a.uploads == []

    def test_comment_owns_a_url_also_in_the_source_links(self):
        a = FakeAssurance(comments_by_control={"5.1": [f"see {URL}"]})
        run(_source_config([URL], selection=Selection.build(all_controls=True)),
            a, [FakeConnector({URL: [_doc()]})])
        # handled once, by the comment path: an explicit control link, not AUTO
        assert len(a.uploads) == 1
        assert a.uploads[0]["auto_link"] is False
        assert a.uploads[0]["controls"] == ["5.1"]

    def test_a_folder_leaves_the_document_a_comment_links_to_the_comment_path(self):
        """The comment links one file; the source links hold the folder it is
        in. The document is uploaded once, with the comment's control, and is
        reported once."""
        a = FakeAssurance(comments_by_control={"5.1": [f"see {URL}"]})
        other = _doc(name="Other-2b3c4d5e.html", key="fake:other")
        folder = "https://x.example/wiki/folder"
        report = run(
            _source_config([folder], selection=Selection.build(all_controls=True)),
            a, [FakeConnector({URL: [_doc()], folder: [_doc(), other]})])
        assert sorted((u["title"], u["auto_link"]) for u in a.uploads) == [
            ("doc-1a2b3c4d.html", False), ("doc-2b3c4d5e.html", True)]
        ids = [i.evidence_id for i in report.items]
        assert sorted(ids) == sorted(set(ids)) and len(ids) == 2

    def test_a_probed_folder_skips_the_document_a_comment_handled(self):
        from assurance.core import Probe

        a = FakeAssurance(comments_by_control={"5.1": [f"see {URL}"]})
        a.seed(EID, marker="v1", linked={"5.1"})
        a.seed("assurance://doc-2b3c4d5e.html", marker="v1", title="Other-2b3c4d5e.html")
        folder = "https://x.example/wiki/folder"
        other = _doc(name="Other-2b3c4d5e.html", key="fake:other")
        connector = FakeConnector(
            {URL: [_doc()], folder: [_doc(), other]},
            probes={folder: [Probe(title="Policy-1a2b3c4d.html", marker="v1"),
                             Probe(title="Other-2b3c4d5e.html", marker="v1")]})
        report = run(
            _source_config([folder], selection=Selection.build(all_controls=True)),
            a, [connector])
        ids = [i.evidence_id for i in report.items]
        assert sorted(ids) == [EID, "assurance://doc-2b3c4d5e.html"]
        assert a.uploads == []

    def test_a_document_two_source_links_reach_is_handled_once(self):
        """The list holds a file and the folder the file is in. The document
        is uploaded once and reported once."""
        a = FakeAssurance()
        other = _doc(name="Other-2b3c4d5e.html", key="fake:other")
        folder = "https://x.example/wiki/folder"
        report = run(_source_config([URL, folder]), a,
                     [FakeConnector({URL: [_doc()], folder: [_doc(), other]})])
        assert sorted(u["title"] for u in a.uploads) == [
            "doc-1a2b3c4d.html", "doc-2b3c4d5e.html"]
        ids = [i.evidence_id for i in report.items]
        assert sorted(ids) == [EID, "assurance://doc-2b3c4d5e.html"]

    def test_a_probed_folder_skips_the_document_an_earlier_source_link_handled(self):
        """Both links settle from metadata. The shared document is read from
        AWS Assurance once, not once per link."""
        from assurance.core import Probe

        a = FakeAssurance()
        a.seed(EID, marker="v1")
        a.seed("assurance://doc-2b3c4d5e.html", marker="v1", title="Other-2b3c4d5e.html")
        folder = "https://x.example/wiki/folder"
        other = _doc(name="Other-2b3c4d5e.html", key="fake:other")
        policy = Probe(title="Policy-1a2b3c4d.html", marker="v1")
        connector = FakeConnector(
            {URL: [_doc()], folder: [_doc(), other]},
            probes={URL: [policy],
                    folder: [policy, Probe(title="Other-2b3c4d5e.html", marker="v1")]})
        report = run(_source_config([URL, folder]), a, [connector])
        ids = [i.evidence_id for i in report.items]
        assert sorted(ids) == [EID, "assurance://doc-2b3c4d5e.html"]
        assert a.reads == 2
        assert connector.fetches == []
        assert a.uploads == []

    def test_both_sources_in_one_sweep(self):
        a = FakeAssurance(comments_by_control={"5.1": [f"see {URL}"]})
        other = _doc(name="Other-2b3c4d5e.html", key="fake:other")
        run(_source_config([OTHER_URL], selection=Selection.build(all_controls=True)),
            a, [FakeConnector({URL: [_doc()], OTHER_URL: [other]})])
        pairs = [(u["auto_link"], u["controls"]) for u in a.uploads]
        assert len(pairs) == 2
        assert (False, ["5.1"]) in pairs   # comment-driven, explicit control
        assert (True, []) in pairs         # source link, linkMode=AUTO

    def test_a_comment_event_does_not_collect_the_source_links(self):
        """A comment event asks for its own documents. Collecting every source
        link on each comment would queue comment events behind full passes."""
        a = FakeAssurance(comments_by_control={"5.1": [f"see {URL}"]})
        other = _doc(name="Other-2b3c4d5e.html", key="fake:other")
        connector = FakeConnector({URL: [_doc()], OTHER_URL: [other]})
        report = run(
            _source_config([OTHER_URL], selection=Selection.build(all_controls=True)),
            a, [connector], comment_keys=[("5.1", "5.1-c0")])
        assert connector.fetches == [URL]
        assert [u["auto_link"] for u in a.uploads] == [False]
        assert all(i.control is not None for i in report.items)

    def test_a_changed_document_assesses_the_controls_it_is_linked_to(self):
        """A document a comment linked earlier, now also in the source links.
        A source-only run uploads its new version. Without an assessment here
        the control would never be assessed against it, because the next sweep
        finds the marker unchanged."""
        a = FakeAssurance()
        a.seed(EID, marker="v0", linked={"5.1"})
        report = run(_source_config([URL]), a, [FakeConnector({URL: [_doc()]})])
        assert len(a.uploads) == 1
        assert a.uploads[0]["evidence_id"] == EID
        assert a.uploads[0]["auto_link"] is True
        assert report.versioned == 1
        assert a.assessments == ["5.1"]

    def test_a_changed_document_without_links_starts_no_assessment(self):
        a = FakeAssurance()
        a.seed(EID, marker="v0")
        report = run(_source_config([URL]), a, [FakeConnector({URL: [_doc()]})])
        assert report.versioned == 1
        assert a.assessments == []

    def test_a_refused_auto_link_stops_the_source_pass_with_one_error(self):
        """The refusal is the same for every document: auto-linking is not
        available for the account. One error, and no further fetches."""
        a = FakeAssurance()
        a.refuse_auto_link = True
        other = _doc(name="Other-2b3c4d5e.html", key="fake:other")
        connector = FakeConnector({URL: [_doc()], OTHER_URL: [other]})
        report = run(_source_config([URL, OTHER_URL]), a, [connector])
        assert connector.fetches == [URL]
        assert a.uploads == []
        assert len(report.errors) == 1
        assert "linkMode=AUTO" in report.errors[0]
        assert "2 link(s) were not collected" in report.errors[0]

    def test_a_refused_auto_link_does_not_stop_the_comment_path(self):
        a = FakeAssurance(comments_by_control={"5.1": [f"see {URL}"]})
        a.refuse_auto_link = True
        other = _doc(name="Other-2b3c4d5e.html", key="fake:other")
        report = run(
            _source_config([OTHER_URL], selection=Selection.build(all_controls=True)),
            a, [FakeConnector({URL: [_doc()], OTHER_URL: [other]})])
        assert [u["controls"] for u in a.uploads] == [["5.1"]]
        assert a.assessments == ["5.1"]
        assert len(report.errors) == 1
