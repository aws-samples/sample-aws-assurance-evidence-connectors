"""Tests for the Lambda entrypoint (`assurance/awslambda.py`): the
`build_config` env contract and the handler's no-raise contract.

Offline. `run` and the EventBridge client are patched so nothing touches
the service; env is manipulated with monkeypatch only.
"""

from __future__ import annotations

import json
import logging
from unittest.mock import MagicMock

import pytest

from assurance import awslambda
from assurance.bridge import RunReport
from assurance.config import Config, ConfigError

# Syntactically valid environment ARN. Target.build validates its shape, so a
# placeholder like "arn" would fail for the wrong reason.
ARN = (
    "arn:aws:assurance:us-west-2:111122223333:environment/"
    "1e1a4d3c-0000-4000-8000-abcdefabcdef"
)

# The vars a well-formed invocation has set. ASSURANCE_STATE_PREFIX is from
# earlier releases and must be ignored; ASSURANCE_CONNECTORS is read by
# build_config; the four Target vars go
# through _required inside build_config.
REQUIRED = {
    "ASSURANCE_ENVIRONMENT_ARN": ARN,
    "ASSURANCE_PROJECT": "p",
    "ASSURANCE_FRAMEWORK": "AWS:CIS-Security-Controls",
    "ASSURANCE_FRAMEWORK_VERSION": "8.1",
    "ASSURANCE_STATE_PREFIX": "s3://bucket/prefix",
    "ASSURANCE_CONNECTORS": '{"connectors": {"localdrive": {}}}',
}

# Every var the module reads, so a value leaking in from the real process env
# cannot change a result.
_ALL_VARS = (
    *REQUIRED,
    "ASSURANCE_CONTROL_IDS",
    "ASSURANCE_CONTROL_GROUPS",
    "ASSURANCE_SOURCES_PATH",
    "ASSURANCE_COMMENTS",
    "ASSURANCE_MAX_WORKERS",
    "ASSURANCE_ENDPOINT_URL",
    "ASSURANCE_LOG_LEVEL",
    "ASSURANCE_EVENT_BUS",
)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """Start every test from a known-empty ASSURANCE_* environment."""
    for name in _ALL_VARS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def restore_logger_level():
    """handler mutates the `assurance` logger level as a process-global side
    effect; restore it so a later test in the suite does not inherit the level."""
    logger = logging.getLogger("assurance")
    previous = logger.level
    yield
    logger.setLevel(previous)


def _set(monkeypatch, **overrides):
    """Set REQUIRED then apply overrides; a None override deletes the var."""
    env = {**REQUIRED, **overrides}
    for name, value in env.items():
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


# --------------------------------------------------------------------------- #
# build_config
# --------------------------------------------------------------------------- #


def test_build_config_defaults_to_all_controls(monkeypatch):
    """Required vars + one connector produce a Config selecting all controls.
    The subset vars narrow, they never enable; if this breaks, comments on
    unlisted controls are silently ignored."""
    _set(monkeypatch)
    config = awslambda.build_config()
    assert isinstance(config, Config)
    assert config.selection.all_controls is True
    assert config.selection.control_ids == ()
    assert config.selection.control_groups == ()


def test_control_ids_strip_and_narrow(monkeypatch):
    """ASSURANCE_CONTROL_IDS narrows the selection; _csv strips whitespace and
    drops empties."""
    _set(monkeypatch, ASSURANCE_CONTROL_IDS="AC-2, AC-3 ")
    config = awslambda.build_config()
    assert config.selection.control_ids == ("AC-2", "AC-3")
    assert config.selection.all_controls is False


@pytest.mark.parametrize(
    "missing",
    [
        "ASSURANCE_ENVIRONMENT_ARN",
        "ASSURANCE_PROJECT",
        "ASSURANCE_FRAMEWORK",
        "ASSURANCE_FRAMEWORK_VERSION",
    ],
)
def test_missing_required_var_names_it(monkeypatch, missing):
    """Each required Target var, missing in turn, raises ConfigError naming it."""
    _set(monkeypatch, **{missing: None})
    with pytest.raises(ConfigError) as exc:
        awslambda.build_config()
    assert missing in str(exc.value)


def test_connectors_unset_is_rejected(monkeypatch):
    """ASSURANCE_CONNECTORS unset raises ConfigError."""
    _set(monkeypatch, ASSURANCE_CONNECTORS=None)
    with pytest.raises(ConfigError) as exc:
        awslambda.build_config()
    assert "ASSURANCE_CONNECTORS" in str(exc.value)


def test_connectors_malformed_json_is_rejected_with_cause(monkeypatch):
    """Malformed JSON raises ConfigError chained from the JSONDecodeError, so
    the parse failure is not swallowed."""
    _set(monkeypatch, ASSURANCE_CONNECTORS="{not json")
    with pytest.raises(ConfigError) as exc:
        awslambda.build_config()
    assert isinstance(exc.value.__cause__, json.JSONDecodeError)


def test_connectors_empty_mapping_is_rejected(monkeypatch):
    """Well-formed JSON that declares no connectors raises ConfigError."""
    _set(monkeypatch, ASSURANCE_CONNECTORS='{"connectors":{}}')
    with pytest.raises(ConfigError) as exc:
        awslambda.build_config()
    assert "connector" in str(exc.value).lower()


def test_connectors_bare_mapping_without_wrapper(monkeypatch):
    """A bare mapping with no `connectors` wrapper is accepted, identically to
    the wrapped form."""
    _set(monkeypatch, ASSURANCE_CONNECTORS='{"localdrive": {}}')
    bare = awslambda.build_config()
    _set(monkeypatch, ASSURANCE_CONNECTORS='{"connectors": {"localdrive": {}}}')
    wrapped = awslambda.build_config()
    assert bare.connectors == {"localdrive": {}}
    assert bare.connectors == wrapped.connectors


# --------------------------------------------------------------------------- #
# handler — the no-raise contract
# --------------------------------------------------------------------------- #


def test_handler_missing_var_returns_error_without_raising(monkeypatch):
    """A missing required var makes handler return an error dict, not raise."""
    run = MagicMock()
    monkeypatch.setattr(awslambda, "run", run)
    _set(monkeypatch, ASSURANCE_ENVIRONMENT_ARN=None)

    out = awslambda.handler()  # a raise here fails the test outright

    assert out["ok"] is False
    assert out["error"].startswith("ConfigError:")
    run.assert_not_called()


def test_handler_happy_path_no_errors_is_ok(monkeypatch):
    """run returning a report with no errors: ok True, and out is the report's
    dict plus the ok key."""
    report = RunReport()
    run = MagicMock(return_value=report)
    monkeypatch.setattr(awslambda, "run", run)
    _set(monkeypatch)

    out = awslambda.handler()

    assert out["ok"] is True
    assert out == {**report.as_dict(), "ok": True, "trigger": "sweep"}
    run.assert_called_once()


def test_handler_happy_path_with_errors_is_not_ok(monkeypatch):
    """run returning a report carrying errors: ok False, same shape."""
    report = RunReport(errors=["boom"])
    run = MagicMock(return_value=report)
    monkeypatch.setattr(awslambda, "run", run)
    _set(monkeypatch)

    out = awslambda.handler()

    assert out["ok"] is False
    assert out == {**report.as_dict(), "ok": False, "trigger": "sweep"}


def test_handler_run_failure_returns_error_and_does_not_raise(monkeypatch):
    """handler must not raise on a run-level failure.

    A raise loses the whole report and, on a scheduled invocation, becomes a
    Lambda error metric with no record of what was collected. watermark.save()
    at the end of a run is the realistic trigger.
    """
    run = MagicMock(side_effect=RuntimeError("watermark.save failed"))
    monkeypatch.setattr(awslambda, "run", run)
    _set(monkeypatch)

    out = awslambda.handler()

    assert out["ok"] is False
    assert out["error"] == "RuntimeError: watermark.save failed"
    run.assert_called_once()



@pytest.mark.parametrize("bad", ["info", "verbose", "", "  ", "LOGGER", "Debug", "20"])
def test_an_unreadable_log_level_does_not_raise(monkeypatch, bad):
    """A bad ASSURANCE_LOG_LEVEL must degrade to INFO, not break the no-raise
    contract (setLevel runs before the try blocks).

    Level names are case-sensitive ('info' raises ValueError), and
    getattr(logging, name) is no fix: 'LOGGER' resolves to the Logger class,
    which setLevel also rejects.
    """
    report = RunReport()
    monkeypatch.setattr(awslambda, "run", MagicMock(return_value=report))
    _set(monkeypatch)
    monkeypatch.setenv("ASSURANCE_LOG_LEVEL", bad)

    out = awslambda.handler()

    assert out["ok"] is True, f"{bad!r} must not sink the tick"


def test_a_valid_log_level_is_still_applied(monkeypatch):
    """Normalising must not flatten every level to INFO."""
    import logging

    monkeypatch.setattr(awslambda, "run", MagicMock(return_value=RunReport()))
    _set(monkeypatch)
    monkeypatch.setenv("ASSURANCE_LOG_LEVEL", "debug")  # lowercase, still valid

    try:
        awslambda.handler()
        assert logging.getLogger("assurance").level == logging.DEBUG
    finally:
        logging.getLogger("assurance").setLevel(logging.INFO)


# --- triggers -----------------------------------------------------------------

import base64
import gzip


def _trail_record(**over):
    record = {
        "eventSource": "assurance.amazonaws.com",
        "eventName": "CreateComment",
        "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::1:assumed-role/Admin/x"},
        "requestParameters": {
            "environmentArn": ARN, "project": "p", "framework": "AWS:CIS-Security-Controls",
            "frameworkVersion": "8.1", "controlId": "5.1",
            "content": "HIDDEN_DUE_TO_SECURITY_REASONS",
        },
        "responseElements": {"commentId": "c-1"},
    }
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(record.get(key), dict):
            record[key] = {**record[key], **value}
        else:
            record[key] = value
    return record


def _logs_event(*records):
    batch = {"logEvents": [{"id": str(i), "message": json.dumps(r)}
                           for i, r in enumerate(records)]}
    data = base64.b64encode(gzip.compress(json.dumps(batch).encode())).decode()
    return {"awslogs": {"data": data}}


def _target():
    from assurance.config import Target

    return Target.build(ARN, "p", "AWS:CIS-Security-Controls", "8.1")


class TestCommentKeys:
    def test_human_comment_is_selected(self):
        assert awslambda.comment_keys(_logs_event(_trail_record()), _target()) == [("5.1", "c-1")]

    def test_update_comment_uses_the_request_comment_id(self):
        record = _trail_record(eventName="UpdateComment", responseElements={},
                               requestParameters={"commentId": "c-9"})
        record["responseElements"] = {}
        assert awslambda.comment_keys(_logs_event(record), _target()) == [("5.1", "c-9")]

    @pytest.mark.parametrize("over", [
        {"userIdentity": {"invokedBy": "assurance.amazonaws.com"}},  # the evaluator
        {"requestParameters": {"project": "other"}},
        {"requestParameters": {"frameworkVersion": "2013"}},
        {"requestParameters": {"environmentArn": ARN.replace("1e1a", "ffff")}},
        {"eventName": "DeleteComment"},
        {"eventSource": "s3.amazonaws.com"},
        {"errorCode": "AccessDenied"},
    ])
    def test_other_events_are_ignored(self, over):
        assert awslambda.comment_keys(_logs_event(_trail_record(**over)), _target()) == []

    @pytest.mark.parametrize("odd", ["5", "true", '"x"', "[1, 2]", "null"])
    def test_a_line_that_is_not_an_object_does_not_drop_the_batch(self, odd):
        event = _logs_event(_trail_record())
        batch = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
        batch["logEvents"].insert(0, {"id": "odd", "message": odd})
        event["awslogs"]["data"] = base64.b64encode(gzip.compress(json.dumps(batch).encode())).decode()
        assert awslambda.comment_keys(event, _target()) == [("5.1", "c-1")]

    @pytest.mark.parametrize("field,kept", [
        ("requestParameters", False),   # no project, so not this project's comment
        ("responseElements", False),    # no comment id to read
        ("userIdentity", True),         # no invokedBy, so read as a person's comment
    ])
    def test_list_shaped_fields_never_raise(self, field, kept):
        odd = _trail_record(responseElements={"commentId": "c-odd"})
        odd[field] = ["not", "an", "object"]
        keys = awslambda.comment_keys(_logs_event(odd, _trail_record()), _target())
        assert keys == ([("5.1", "c-odd"), ("5.1", "c-1")] if kept else [("5.1", "c-1")])

    def test_bare_environment_id_matches(self):
        record = _trail_record(requestParameters={"environmentArn": ARN.rsplit("/", 1)[1]})
        assert awslambda.comment_keys(_logs_event(record), _target()) == [("5.1", "c-1")]

    def test_duplicates_and_garbage_are_dropped(self):
        event = _logs_event(_trail_record(), _trail_record())
        batch = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
        batch["logEvents"].append({"id": "x", "message": "not json"})
        event["awslogs"]["data"] = base64.b64encode(gzip.compress(json.dumps(batch).encode())).decode()
        assert awslambda.comment_keys(event, _target()) == [("5.1", "c-1")]


class TestDispatch:
    def _run(self, monkeypatch, event):
        _set(monkeypatch)
        run = MagicMock(return_value=RunReport())
        monkeypatch.setattr(awslambda, "run", run)
        return awslambda.handler(event, None), run

    def test_empty_event_is_a_sweep(self, monkeypatch):
        out, run = self._run(monkeypatch, {})
        assert out["ok"] and out["trigger"] == "sweep"
        assert run.call_args.kwargs["comment_keys"] is None
        assert run.call_args.kwargs["assess_all"] is False

    def test_scheduled_sweep(self, monkeypatch):
        out, run = self._run(monkeypatch, {"mode": "sweep"})
        assert out["trigger"] == "sweep" and run.called

    def test_logs_event_runs_comment_mode(self, monkeypatch):
        out, run = self._run(monkeypatch, _logs_event(_trail_record()))
        assert out["trigger"] == "comment"
        assert run.call_args.kwargs["comment_keys"] == [("5.1", "c-1")]

    def test_logs_event_for_another_project_does_not_run(self, monkeypatch):
        out, run = self._run(monkeypatch, _logs_event(
            _trail_record(requestParameters={"project": "other"})))
        assert out == {"ok": True, "trigger": "comment", "comments": 0}
        assert not run.called

    def test_bus_request_for_listed_controls(self, monkeypatch):
        out, run = self._run(monkeypatch, {
            "source": "assurance.evidence-import", "detail-type": "EvidenceImportRequest",
            "detail": {"mode": "full-refresh", "project": "p", "controls": ["5.1", " 8.24 "]}})
        assert out["trigger"] == "request"
        config = run.call_args.args[0]
        assert config.selection.control_ids == ("5.1", "8.24")

    def test_bus_request_assess_all(self, monkeypatch):
        out, run = self._run(monkeypatch, {
            "source": "assurance.evidence-import",
            "detail": {"controls": "all", "assess": "all"}})
        assert run.call_args.kwargs["assess_all"] is True
        assert run.call_args.args[0].selection.all_controls

    @pytest.mark.parametrize("detail", [
        {"project": "other"},
        {"mode": "retry"},
        {"controls": []},
        {"controls": "5.1"},
        {"assess": "sometimes"},
        {"controls": ["5.1"], "assess": "all"},
    ])
    def test_bad_bus_requests_are_rejected_without_running(self, monkeypatch, detail):
        out, run = self._run(monkeypatch, {"source": "assurance.evidence-import",
                                           "detail": detail})
        assert out["ok"] is False and not run.called

    def test_unknown_mode_is_rejected(self, monkeypatch):
        out, run = self._run(monkeypatch, {"mode": "retry"})
        assert out["ok"] is False and not run.called

    def test_state_prefix_from_earlier_releases_is_ignored(self, monkeypatch):
        _set(monkeypatch, ASSURANCE_STATE_PREFIX=None)
        monkeypatch.setattr(awslambda, "run", MagicMock(return_value=RunReport()))
        assert awslambda.handler({}, None)["ok"]


class FakeEvents:
    def __init__(self, failed=0):
        self.entries = []
        self.failed = failed

    def put_events(self, Entries):
        self.entries.extend(Entries)
        return {"FailedEntryCount": self.failed, "Entries": Entries}


class TestKickstart:
    def test_terraform_kickstart_puts_one_full_refresh_and_does_not_run(self, monkeypatch):
        _set(monkeypatch)
        requests = []
        monkeypatch.setattr(awslambda, "put_request", lambda detail: requests.append(detail))
        run = MagicMock()
        monkeypatch.setattr(awslambda, "run", run)
        assert awslambda.handler({"mode": "kickstart"}, None) == {"ok": True, "trigger": "kickstart"}
        assert not run.called
        assert requests == [{"mode": "full-refresh", "project": "p", "controls": "all",
                             "assess": "changed", "requestedBy": "kickstart"}]

    def test_failed_terraform_kickstart_is_reported_as_kickstart(self, monkeypatch):
        _set(monkeypatch)

        def rejected(detail):
            raise RuntimeError("PutEvents rejected the request")

        monkeypatch.setattr(awslambda, "put_request", rejected)
        out = awslambda.handler({"mode": "kickstart"}, None)
        assert out["ok"] is False and out["trigger"] == "kickstart"
        assert "PutEvents rejected" in out["error"]

    def test_put_request_targets_the_default_bus(self, monkeypatch):
        events = FakeEvents()
        awslambda.put_request({"mode": "full-refresh"}, events_client=events)
        (entry,) = events.entries
        assert entry["Source"] == "assurance.evidence-import"
        assert entry["DetailType"] == "EvidenceImportRequest"
        assert entry["EventBusName"] == "default"

    def test_put_request_honours_the_bus_variable(self, monkeypatch):
        monkeypatch.setenv("ASSURANCE_EVENT_BUS", "custom")
        events = FakeEvents()
        awslambda.put_request({"mode": "full-refresh"}, events_client=events)
        assert events.entries[0]["EventBusName"] == "custom"

    def test_rejected_put_raises_so_terraform_sees_it(self):
        with pytest.raises(RuntimeError):
            awslambda.put_request({"mode": "full-refresh"}, events_client=FakeEvents(failed=1))


class TestCustomResource:
    def _event(self, request_type):
        return {"RequestType": request_type, "ResponseURL": "https://cfn.example/presigned",
                "StackId": "stack", "RequestId": "req", "LogicalResourceId": "Kickstart"}

    @pytest.mark.parametrize("request_type,kicks", [("Create", True), ("Update", True),
                                                    ("Delete", False)])
    def test_answers_success_for_every_request_type(self, monkeypatch, request_type, kicks):
        _set(monkeypatch)
        kicked, answers = [], []
        monkeypatch.setattr(awslambda, "_kickstart", lambda project: kicked.append(project))
        monkeypatch.setattr(awslambda, "_answer_cloudformation",
                            lambda event, context, ok, reason: answers.append((ok, reason)))
        out = awslambda.handler(self._event(request_type), None)
        assert out["ok"] and answers and answers[0][0] is True
        assert kicked == (["p"] if kicks else [])

    def test_failed_kickstart_still_answers_success(self, monkeypatch):
        _set(monkeypatch)
        answers = []

        def boom(project):
            raise RuntimeError("AccessDenied")

        monkeypatch.setattr(awslambda, "_kickstart", boom)
        monkeypatch.setattr(awslambda, "_answer_cloudformation",
                            lambda event, context, ok, reason: answers.append((ok, reason)))
        awslambda.handler(self._event("Create"), None)
        assert answers[0][0] is True and "AccessDenied" in answers[0][1]

    def test_answer_failure_does_not_raise(self, monkeypatch):
        _set(monkeypatch)
        monkeypatch.setattr(awslambda, "_kickstart", lambda project: None)

        def unreachable(*a):
            raise OSError("no route")

        monkeypatch.setattr(awslambda, "_answer_cloudformation", unreachable)
        assert awslambda.handler(self._event("Create"), None)["ok"]

    def test_answer_body_is_what_cloudformation_expects(self, monkeypatch):
        sent = {}

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def urlopen(request, timeout):
            sent["method"] = request.get_method()
            sent["url"] = request.full_url
            sent["body"] = json.loads(request.data)
            return Response()

        monkeypatch.setattr(awslambda.urllib.request, "urlopen", urlopen)
        awslambda._answer_cloudformation(self._event("Delete"), None, True, "no action")
        assert sent["method"] == "PUT" and sent["url"] == "https://cfn.example/presigned"
        body = sent["body"]
        assert body["Status"] == "SUCCESS"
        assert body["PhysicalResourceId"] == "assurance-evidence-import-kickstart"
        assert (body["StackId"], body["RequestId"], body["LogicalResourceId"]) == (
            "stack", "req", "Kickstart")


# --------------------------------------------------------------------------- #
# source links and the comment switch
# --------------------------------------------------------------------------- #

LINKS = ("https://drive.example/folder",)


def test_a_sources_path_keeps_the_all_controls_sweep(monkeypatch):
    """Source links are in addition to comments. Turning them on must not
    narrow or stop the comment sweep; only ASSURANCE_COMMENTS=off does."""
    _set(monkeypatch, ASSURANCE_SOURCES_PATH="/p/sources")
    config = awslambda.build_config()
    assert config.selection.all_controls is True


def test_build_config_reads_no_source_links(monkeypatch):
    """The handler reads them, and only for a trigger that collects them."""
    load = MagicMock(return_value=LINKS)
    monkeypatch.setattr(awslambda, "load_sources_from_ssm", load)
    _set(monkeypatch, ASSURANCE_SOURCES_PATH="/p/sources")
    assert awslambda.build_config().sources == ()
    assert not load.called


def test_comments_off_is_a_source_only_config_without_a_framework(monkeypatch):
    _set(monkeypatch, ASSURANCE_COMMENTS="off", ASSURANCE_SOURCES_PATH="/p/sources",
         ASSURANCE_FRAMEWORK=None, ASSURANCE_FRAMEWORK_VERSION=None)
    config = awslambda.build_config()
    assert config.selection is None
    assert config.target.has_framework is False


def test_comments_off_without_a_sources_path_is_rejected(monkeypatch):
    _set(monkeypatch, ASSURANCE_COMMENTS="off")
    with pytest.raises(ConfigError, match="nothing to collect"):
        awslambda.build_config()


def test_comments_value_is_on_or_off(monkeypatch):
    _set(monkeypatch, ASSURANCE_COMMENTS="maybe")
    with pytest.raises(ConfigError, match="ASSURANCE_COMMENTS"):
        awslambda.build_config()


def test_a_relative_sources_path_is_rejected(monkeypatch):
    _set(monkeypatch, ASSURANCE_SOURCES_PATH="p/sources")
    with pytest.raises(ConfigError, match="Parameter Store path"):
        awslambda.build_config()


class TestSourceLinkTriggers:
    def _run(self, monkeypatch, event, load=None, **env):
        _set(monkeypatch, **{"ASSURANCE_SOURCES_PATH": "/p/sources", **env})
        run = MagicMock(return_value=RunReport())
        load = load or MagicMock(return_value=LINKS)
        monkeypatch.setattr(awslambda, "run", run)
        monkeypatch.setattr(awslambda, "load_sources_from_ssm", load)
        return awslambda.handler(event, None), run, load

    def test_a_sweep_collects_comments_and_source_links(self, monkeypatch):
        out, run, load = self._run(monkeypatch, {"mode": "sweep"})
        config = run.call_args.args[0]
        assert out["ok"] and out["trigger"] == "sweep"
        assert config.sources == LINKS
        assert config.selection.all_controls is True
        load.assert_called_once_with("/p/sources")

    def test_a_comment_event_does_not_read_the_source_links(self, monkeypatch):
        out, run, load = self._run(monkeypatch, _logs_event(_trail_record()))
        assert out["trigger"] == "comment"
        assert run.call_args.args[0].sources == ()
        assert not load.called

    def test_a_request_for_listed_controls_does_not_read_the_source_links(self, monkeypatch):
        out, run, load = self._run(monkeypatch, {
            "source": "assurance.evidence-import",
            "detail": {"controls": ["5.1"]}})
        assert run.call_args.args[0].sources == ()
        assert not load.called

    def test_a_request_for_all_controls_collects_the_source_links(self, monkeypatch):
        out, run, load = self._run(monkeypatch, {
            "source": "assurance.evidence-import", "detail": {"controls": "all"}})
        config = run.call_args.args[0]
        assert config.sources == LINKS and config.selection.all_controls

    def test_a_source_list_edit_collects_the_links_and_reads_no_comments(self, monkeypatch):
        out, run, load = self._run(monkeypatch, {
            "source": "aws.ssm", "detail": {"name": "/p/sources/links"}})
        config = run.call_args.args[0]
        assert out["ok"] and out["trigger"] == "sources-changed"
        assert config.sources == LINKS
        assert config.selection is None
        assert run.call_args.kwargs["comment_keys"] is None

    def test_the_path_is_compared_as_it_is_read(self, monkeypatch):
        """Whitespace or a trailing slash in the variable must not make the
        guard reject the parameter the loader reads."""
        out, run, load = self._run(
            monkeypatch, {"source": "aws.ssm", "detail": {"name": "/p/sources/links"}},
            ASSURANCE_SOURCES_PATH=" /p/sources/ ")
        assert out["ok"] and run.called
        load.assert_called_once_with("/p/sources")

    @pytest.mark.parametrize("name", ["/other/thing", "/p/sources", "/p/sources-2/links", ""])
    def test_a_parameter_outside_the_path_does_not_run(self, monkeypatch, name):
        out, run, load = self._run(monkeypatch, {"source": "aws.ssm", "detail": {"name": name}})
        assert out["ok"] is False and out["trigger"] == "sources-changed"
        assert not run.called and not load.called

    def test_a_source_list_edit_without_a_configured_path_does_not_run(self, monkeypatch):
        out, run, load = self._run(
            monkeypatch, {"source": "aws.ssm", "detail": {"name": "/p/sources/links"}},
            ASSURANCE_SOURCES_PATH=None)
        assert out["ok"] is False and not run.called

    def test_unreadable_source_links_fail_the_source_pass_only(self, monkeypatch):
        """The comments of the sweep are still collected; the run reports the
        fault and is not ok."""
        load = MagicMock(side_effect=ConfigError("parameter '/p/sources/links' is SecureString"))
        out, run, _ = self._run(monkeypatch, {"mode": "sweep"}, load=load)
        config = run.call_args.args[0]
        assert run.called and config.sources == ()
        assert config.selection.all_controls is True
        assert out["ok"] is False
        assert any("/p/sources" in e and "SecureString" in e for e in out["errors"])

    def test_unreadable_source_links_do_not_touch_a_comment_event(self, monkeypatch):
        load = MagicMock(side_effect=RuntimeError("ThrottlingException"))
        out, run, _ = self._run(monkeypatch, _logs_event(_trail_record()), load=load)
        assert out["ok"] is True and run.called

    def test_a_sweep_with_comments_off_collects_only_the_source_links(self, monkeypatch):
        out, run, load = self._run(monkeypatch, {}, ASSURANCE_COMMENTS="off",
                                   ASSURANCE_FRAMEWORK=None, ASSURANCE_FRAMEWORK_VERSION=None)
        config = run.call_args.args[0]
        assert out["ok"] and config.selection is None and config.sources == LINKS
