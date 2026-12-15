"""AssuranceClient tests with a fake boto3 session — no network."""

import pytest

from assurance.assurance import AssuranceClient
from assurance.config import Target

ARN = (
    "arn:aws:assurance:us-west-2:111122223333:environment/"
    "1e1a4d3c-0000-4000-8000-abcdefabcdef"
)


class FakeApi:
    """Serves canned paginated responses and records call kwargs."""

    def __init__(self, pages_by_op):
        self._pages = pages_by_op
        self.calls = []

    def _serve(self, op, kwargs):
        self.calls.append((op, kwargs))
        pages = self._pages[op]
        idx = 0
        if "nextToken" in kwargs:
            idx = int(kwargs["nextToken"])
        page = dict(pages[idx])
        if idx + 1 < len(pages):
            page["nextToken"] = str(idx + 1)
        return page

    def __getattr__(self, op):
        if op.startswith("_"):
            raise AttributeError(op)
        return lambda **kw: self._serve(op, kw)


class FakeSession:
    def __init__(self, api):
        self._api = api

    def client(self, service, **kw):
        return self._api  # sts unused in these tests


def _client(pages_by_op):
    target = Target.build(ARN, "proj", "AWS:CIS-Security-Controls", "8.1")
    return AssuranceClient(target, boto3_session=FakeSession(FakeApi(pages_by_op)))


class TestPagination:
    def test_control_groups_follows_next_token(self):
        c = _client({
            "list_control_groups": [
                {"controlGroups": [{"controlId": "5"}, {"controlId": "6"}]},
                {"controlGroups": [{"controlId": "7"}]},
            ]
        })
        assert c.control_groups() == ["5", "6", "7"]

    def test_controls_in_group_follows_next_token(self):
        c = _client({
            "list_controls": [
                {"controls": [{"controlId": "5.1"}]},
                {"controls": [{"controlId": "5.2"}]},
            ]
        })
        assert c.controls_in_group("5") == ["5.1", "5.2"]

    def test_comments_follow_next_token_per_control(self):
        # a control with more comments than one page must not drop links
        c = _client({
            "list_comments": [
                {"comments": [{"commentId": "1"}, {"commentId": "2"}]},
                {"comments": [{"commentId": "3"}]},
            ],
            "batch_get_comment": [{"comments": [], "errors": []}],
        })
        c.comments_for_controls(["5.1"], max_workers=1)
        batch = next(kw for op, kw in c._api.calls if op == "batch_get_comment")
        assert [k["commentId"] for k in batch["keys"]] == ["1", "2", "3"]


class TestServiceAuthoredCommentsAreNotSubmissions:
    """Comments written by the service itself are not evidence submissions,
    so they produce no NO_LINK_IN_COMMENT skips."""

    def test_a_customer_reply_on_a_task_is_kept(self):
        """A customer reply on a task is kept: the filter is on authorship,
        not on taskId, so task-scoped replies containing Drive links are read.
        """
        def body(cid, added_by, text, task=None):
            d = {"framework": "AWS:CIS-Security-Controls", "frameworkVersion": "8.1",
                 "controlId": "5.1", "commentId": cid,
                 "content": text, "addedBy": added_by}
            if task:
                d["taskId"] = task
            return d

        c = _client({
            "list_comments": [{"comments": [
                {"commentId": "svc-asks", "taskId": "5.1-R2"},
                {"commentId": "cust-answers", "taskId": "5.1-R2"},
            ]}],
            "batch_get_comment": [{"comments": [
                body("svc-asks", "Assurance",
                     "Provide a document naming the top-management body.",
                     task="5.1-R2"),
                body("cust-answers", "arn:aws:sts::1:assumed-role/R/u",
                     "signature page https://drive.google.com/file/d/abc/view",
                     task="5.1-R2"),
            ], "errors": []}],
        })
        records, failures = c.comments_for_controls(["5.1"], max_workers=1)
        assert [r.comment_id for r in records] == ["cust-answers"]
        assert failures == []

    def test_every_comment_body_is_fetched_so_authorship_can_be_judged(self):
        """All comment bodies are fetched; filtering happens after the batch.

        addedBy only exists on the body, so a summary-stage pre-filter cannot
        judge by author. BatchGetComment takes 100 keys per call, so skipping
        the fetch saves nothing at realistic comment counts.
        """
        c = _client({
            "list_comments": [{"comments": [
                {"commentId": "a"},
                {"commentId": "b", "taskId": "5.1-R2"},
            ]}],
            "batch_get_comment": [{"comments": [], "errors": []}],
        })
        c.comments_for_controls(["5.1"], max_workers=1)
        batch = next(kw for op, kw in c._api.calls if op == "batch_get_comment")
        assert sorted(k["commentId"] for k in batch["keys"]) == ["a", "b"]

    def test_the_run_summary_comment_is_dropped_by_author(self):
        # this comment carries no taskId, so only addedBy identifies it
        def body(cid, added_by, text):
            return {"framework": "AWS:CIS-Security-Controls", "frameworkVersion": "8.1",
                    "controlId": "5.1", "commentId": cid,
                    "content": text, "addedBy": added_by}

        c = _client({
            "list_comments": [{"comments": [
                {"commentId": "summary"}, {"commentId": "customer"},
            ]}],
            "batch_get_comment": [{"comments": [
                body("summary", "Assurance", "Assessment completed with a score of 25%."),
                body("customer", "arn:aws:sts::1:assumed-role/R/u",
                     "our policy https://drive.google.com/file/d/abc/view"),
            ], "errors": []}],
        })
        records, failures = c.comments_for_controls(["5.1"], max_workers=1)
        assert [r.comment_id for r in records] == ["customer"]
        assert failures == []

    def test_a_customer_named_assurance_is_not_silently_ignored(self):
        # exact match, not a prefix or substring: a missed filter costs one
        # spurious skip, a wrong filter drops a real submission
        c = _client({
            "list_comments": [{"comments": [{"commentId": "c1"}]}],
            "batch_get_comment": [{"comments": [{
                "framework": "AWS:CIS-Security-Controls", "frameworkVersion": "8.1",
                "controlId": "5.1", "commentId": "c1",
                "addedBy": "arn:aws:iam::1:role/AssuranceAuditor",
                "content": "https://drive.google.com/file/d/abc/view",
            }], "errors": []}],
        })
        records, _ = c.comments_for_controls(["5.1"], max_workers=1)
        assert [r.comment_id for r in records] == ["c1"]


class TestDiscoveryIsolation:
    def test_one_failing_control_does_not_abort_the_sweep(self):
        class FlakyApi(FakeApi):
            def _serve(self, op, kwargs):
                if op == "list_comments" and kwargs.get("controlId") == "5.2":
                    raise RuntimeError("ThrottlingException")
                return super()._serve(op, kwargs)

        target = Target.build(ARN, "proj", "AWS:CIS-Security-Controls", "8.1")
        api = FlakyApi({
            "list_comments": [{"comments": [{"commentId": "c1"}]}],
            "batch_get_comment": [{
                "comments": [{"framework": "AWS:CIS-Security-Controls", "frameworkVersion": "8.1",
                              "controlId": "5.1", "commentId": "c1",
                              "content": "see https://x.example/wiki/pages/1"}],
                "errors": [],
            }],
        })
        c = AssuranceClient(target, boto3_session=FakeSession(api))
        records, failures = c.comments_for_controls(["5.1", "5.2", "5.3"], max_workers=2)

        # both healthy controls reached the batch fetch; the failure is recorded, not raised
        batch = next(kw for op, kw in api.calls if op == "batch_get_comment")
        assert {k["controlId"] for k in batch["keys"]} == {"5.1", "5.3"}
        assert [r.comment_id for r in records] == ["c1"]
        assert len(failures) == 1
        assert "5.2" in failures[0] and "ThrottlingException" in failures[0]
        assert failures.control_ids == {"5.2"}


class TestResolveControls:
    def test_control_ids_pass_through(self):
        c = _client({})
        assert c.resolve_controls(("5.1", "8.24"), (), False) == ["5.1", "8.24"]

    def test_all_controls_enumerates_groups(self):
        c = _client({
            "list_control_groups": [{"controlGroups": [{"controlId": "5"}]}],
            "list_controls": [{"controls": [{"controlId": "5.1"}]}],
        })
        assert c.resolve_controls((), (), True) == ["5.1"]

    def test_named_groups_do_not_enumerate_all(self):
        c = _client({"list_controls": [{"controls": [{"controlId": "6.1"}]}]})
        assert c.resolve_controls((), ("6",), False) == ["6.1"]
        assert not any(op == "list_control_groups" for op, _ in c._api.calls)

    @pytest.mark.parametrize(
        "args",
        [
            ((), (), False),               # nothing chosen
            (("5.1",), (), True),          # ids AND all
            (("5.1",), ("5",), False),     # ids AND groups
        ],
    )
    def test_conflicting_or_empty_modes_are_rejected(self, args):
        with pytest.raises(ValueError):
            _client({}).resolve_controls(*args)



class TestBatchGetIsolation:
    def _client_with(self, api):
        target = Target.build(ARN, "proj", "AWS:CIS-Security-Controls", "8.1")
        return AssuranceClient(target, boto3_session=FakeSession(api))

    def test_a_failing_chunk_is_recorded_not_raised(self):
        class ChunkFailApi(FakeApi):
            def _serve(self, op, kwargs):
                if op == "batch_get_comment":
                    raise RuntimeError("ThrottlingException")
                return super()._serve(op, kwargs)

        api = ChunkFailApi({"list_comments": [{"comments": [{"commentId": "c1"}]}]})
        records, failures = self._client_with(api).comments_for_controls(
            ["5.1"], max_workers=1
        )
        assert records == []
        assert "BatchGetComment" in failures[0] and "ThrottlingException" in failures[0]
        assert failures.comment_keys == {("5.1", "c1")}
        assert failures.control_ids == set()

    def test_per_key_errors_in_the_response_surface_as_failures(self):
        api = FakeApi({
            "list_comments": [{"comments": [{"commentId": "c1"}, {"commentId": "c2"}]}],
            "batch_get_comment": [{
                "comments": [{"framework": "AWS:CIS-Security-Controls", "frameworkVersion": "8.1",
                              "controlId": "5.1", "commentId": "c1", "content": "ok"}],
                "errors": [{"key": {"framework": "AWS:CIS-Security-Controls",
                                    "frameworkVersion": "8.1",
                                    "controlId": "5.1", "commentId": "c2"},
                            "code": "THROTTLED", "message": "slow down"}],
            }],
        })
        records, failures = self._client_with(api).comments_for_controls(
            ["5.1"], max_workers=1
        )
        assert [r.comment_id for r in records] == ["c1"]
        assert "c2" in failures[0] and "THROTTLED" in failures[0]
        assert failures.comment_keys == {("5.1", "c2")}
        assert failures.control_ids == set()


    def test_a_malformed_comment_entry_is_recorded_not_raised(self):
        api = FakeApi({
            "list_comments": [{"comments": [{"commentId": "c1"}, {"commentId": "c2"}]}],
            "batch_get_comment": [{
                "comments": [
                    {"commentId": "c1"},  # malformed: no controlId
                    {"framework": "AWS:CIS-Security-Controls", "frameworkVersion": "8.1",
                     "controlId": "5.1", "commentId": "c2", "content": "ok"},
                ],
                "errors": [],
            }],
        })
        records, failures = self._client_with(api).comments_for_controls(
            ["5.1"], max_workers=1
        )
        assert [r.comment_id for r in records] == ["c2"]
        assert "malformed" in failures[0]



class TestPutEvidence:
    """UpdateEvidence re-states the control link after every upload."""

    def _upload(self, api_pages):

        c = _client(api_pages)
        return c, c.put_evidence(
            content=b"%PDF-x",
            reference=None,
            title="Policy-v1.pdf",
            mime="application/pdf",
            description="d",
            controls=["5.18"],
        )

    def test_every_upload_is_followed_by_an_explicit_link(self):
        c, (eid, version) = self._upload({
            "put_evidence": [{"evidenceId": "assurance://Policy-v1.pdf",
                              "version": 2}],
            "update_evidence": [{}],
        })
        assert (eid, version) == ("assurance://Policy-v1.pdf", 2)
        ops = [op for op, _ in c._api.calls]
        assert ops == ["put_evidence", "update_evidence"]
        _, link_kwargs = c._api.calls[1]
        assert link_kwargs["evidenceId"] == "assurance://Policy-v1.pdf"
        assert link_kwargs["addControlReferenceLinks"] == [{
            "framework": "AWS:CIS-Security-Controls",
            "frameworkVersion": "8.1",
            "controlId": "5.18",
        }]

    def test_a_failed_link_keeps_the_upload_and_reports_the_link(self):
        """The bytes are stored before UpdateEvidence runs. A failed link raises
        LinkNotAsserted with the uploaded evidence, so the caller can keep the
        upload and retry the link."""
        from assurance.assurance import LinkNotAsserted

        c = _client({
            "put_evidence": [{"evidenceId": "assurance://Policy-v1.pdf",
                              "version": 2}],
        })  # update_evidence has no canned page -> KeyError from the fake

        with pytest.raises(LinkNotAsserted) as raised:
            c.put_evidence(
                content=b"%PDF-x",
                reference=None,
                title="Policy-v1.pdf",
                mime="application/pdf",
                description="d",
                controls=["5.18"],
            )

        assert (raised.value.evidence_id, raised.value.version) == \
            ("assurance://Policy-v1.pdf", 2)
        assert [op for op, _ in c._api.calls] == ["put_evidence", "update_evidence"]


class TestEvidenceState:
    def test_parses_marker_title_and_framework_links(self):
        c = _client({"get_evidence": [{
            "evidenceId": "assurance://doc-1a2b3c4d.pdf", "version": 4,
            "title": "Policy-1a2b3c4d.pdf",
            "description": "marker=abc source=gdrive",
            "linkedControls": [
                {"framework": "AWS:CIS-Security-Controls", "frameworkVersion": "8.1", "controlId": "5.1"},
                {"framework": "AWS:NIST", "frameworkVersion": "R5", "controlId": "AC-1"},
            ],
        }]})
        state = c.evidence("assurance://doc-1a2b3c4d.pdf")
        assert (state.version, state.title, state.marker) == (4, "Policy-1a2b3c4d.pdf", "abc")
        assert state.linked == {"5.1"}  # other frameworks are not ours to assess

    def test_absent_item_is_none(self):
        from botocore.exceptions import ClientError

        class Api(FakeApi):
            def get_evidence(self, **kw):
                raise ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetEvidence")

        c = _client({})
        c._api = Api({})
        assert c.evidence("assurance://x") is None

    def test_other_errors_raise(self):
        from botocore.exceptions import ClientError

        class Api(FakeApi):
            def get_evidence(self, **kw):
                raise ClientError({"Error": {"Code": "ThrottlingException"}}, "GetEvidence")

        c = _client({})
        c._api = Api({})
        with pytest.raises(ClientError):
            c.evidence("assurance://x")


class TestEvidenceWrites:
    def test_new_version_passes_the_evidence_id(self):
        c = _client({"put_evidence": [{"evidenceId": "assurance://doc-1.pdf", "version": 5}],
                     "update_evidence": [{}]})
        c.put_evidence(content=b"%PDF", reference=None, title="P-1.pdf",
                       mime="application/pdf", description="marker=v2",
                       controls=[], evidence_id="assurance://doc-1.pdf")
        op, kw = c._api.calls[0]
        assert op == "put_evidence" and kw["evidenceId"] == "assurance://doc-1.pdf"
        assert kw["controlReferences"] == []
        assert [op for op, _ in c._api.calls] == ["put_evidence"]  # nothing to link

    def test_auto_link_sends_link_mode_and_names_no_control(self):
        c = _client({"put_evidence": [{"evidenceId": "assurance://doc-1.pdf", "version": 1}]})
        c.put_evidence(content=b"%PDF", reference=None, title="doc-1.pdf",
                       mime="application/pdf", description="marker=v1",
                       controls=[], auto_link=True)
        op, kw = c._api.calls[0]
        assert kw["linkMode"] == "AUTO"
        assert "controlReferences" not in kw
        assert kw["title"] == "doc-1.pdf"
        # AWS Assurance links it after analysis: there is no link to re-state
        assert [op for op, _ in c._api.calls] == ["put_evidence"]

    def test_auto_link_new_version_keeps_the_evidence_id_and_title(self):
        c = _client({"put_evidence": [{"evidenceId": "assurance://doc-1.pdf", "version": 2}]})
        c.put_evidence(content=b"%PDF", reference=None, title="Policy-1.pdf",
                       mime="application/pdf", description="marker=v2",
                       controls=[], evidence_id="assurance://doc-1.pdf", auto_link=True)
        _, kw = c._api.calls[0]
        assert (kw["evidenceId"], kw["title"], kw["linkMode"]) == (
            "assurance://doc-1.pdf", "Policy-1.pdf", "AUTO")

    def _refusing(self, code):
        from botocore.exceptions import ClientError

        class Api(FakeApi):
            def put_evidence(self, **kw):
                raise ClientError({"Error": {"Code": code, "Message": "refused"}}, "PutEvidence")

        c = _client({})
        c._api = Api({})
        return c

    def _put(self, c, **kw):
        return c.put_evidence(content=b"%PDF", reference=None, title="doc-1.pdf",
                              mime="application/pdf", description="marker=v1",
                              controls=kw.pop("controls", []), **kw)

    def test_a_refused_auto_link_is_its_own_error(self):
        """The refusal holds for every document, so the caller can stop."""
        from assurance.assurance import AutoLinkRefused

        with pytest.raises(AutoLinkRefused, match="AccessDeniedException"):
            self._put(self._refusing("AccessDeniedException"), auto_link=True)

    def test_other_auto_link_errors_stay_per_document(self):
        from botocore.exceptions import ClientError

        with pytest.raises(ClientError):
            self._put(self._refusing("ThrottlingException"), auto_link=True)

    def test_access_denied_on_the_comment_path_is_unchanged(self):
        from botocore.exceptions import ClientError

        with pytest.raises(ClientError):
            self._put(self._refusing("AccessDeniedException"), controls=["5.1"])

    def test_link_unlink_and_title_are_update_evidence_calls(self):
        c = _client({"update_evidence": [{}, {}, {}]})
        c.link_evidence("assurance://d", ["5.1", "8.24"])
        c.unlink_evidence("assurance://d", ["9.1"])
        c.set_title("assurance://d", "Policy-1.pdf")
        kws = [kw for _, kw in c._api.calls]
        assert [r["controlId"] for r in kws[0]["addControlReferenceLinks"]] == ["5.1", "8.24"]
        assert [r["controlId"] for r in kws[1]["removeControlReferenceLinks"]] == ["9.1"]
        assert kws[2]["title"] == "Policy-1.pdf"

    def test_empty_link_lists_make_no_call(self):
        c = _client({})
        c.link_evidence("assurance://d", [])
        c.unlink_evidence("assurance://d", [])
        assert c._api.calls == []


class TestAssessmentCalls:
    def test_framework_assessment_names_no_control(self):
        c = _client({"start_assessment": [{"assessmentId": "a-1"}]})
        assert c.start_framework_assessment() == "a-1"
        _, kw = c._api.calls[0]
        assert "controlId" not in kw and kw["project"] == c.target.project


class TestDescriptionFields:
    def test_round_trip(self):
        from assurance.assurance import compose_description, parse_marker

        d = compose_description("abc", "source=gdrive id=1")
        assert d == "marker=abc source=gdrive id=1"
        assert parse_marker(d) == "abc"

    def test_missing_marker(self):
        from assurance.assurance import compose_description, parse_marker

        assert parse_marker("customer wrote this") is None
        assert compose_description(None, "source=x") == "source=x"

    def test_marker_survives_the_length_limit(self):
        from assurance.assurance import compose_description, parse_marker

        d = compose_description("abc", "x=" + "y" * 5000)
        assert len(d) == 1024 and parse_marker(d) == "abc"

    def test_whitespace_cannot_break_parsing(self):
        from assurance.assurance import compose_description, parse_marker

        assert parse_marker(compose_description("a b", "")) == "a_b"

    def test_a_description_from_an_earlier_build_still_parses(self):
        from assurance.assurance import parse_marker

        assert parse_marker("marker=abc pending=5.1 source=gdrive") == "abc"


class TestComments:
    def test_reads_named_comments_and_drops_service_ones(self):
        c = _client({"batch_get_comment": [{"comments": [
            {"controlId": "5.1", "commentId": "c1", "content": "see https://x", "addedBy": "ann"},
            {"controlId": "5.1", "commentId": "c2", "content": "agent", "addedBy": "Assurance"},
        ]}]})
        records, failures = c.comments([("5.1", "c1"), ("5.1", "c2")])
        assert [r.comment_id for r in records] == ["c1"] and failures == []
        _, kw = c._api.calls[0]
        assert kw["keys"][0] == {"framework": c.target.framework,
                                 "frameworkVersion": c.target.framework_version,
                                 "controlId": "5.1", "commentId": "c1"}
