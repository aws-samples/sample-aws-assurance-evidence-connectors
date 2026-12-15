"""Lambda entrypoint.

One function handles every trigger. The event decides what a run does:

    CloudWatch Logs subscription   comment events from the customer's CloudTrail
                                   trail; refresh the documents those comments
                                   link and assess their controls. The source
                                   links are not collected
    {"mode": "sweep"} or {}         scheduled run: check every source link and,
                                   in comment mode, every document a comment
                                   links; assess the controls whose evidence
                                   changed
    EventBridge event, source       the source links changed in Parameter Store;
    aws.ssm                        collect them again. Comments are not read
    EventBridge event, source       operator request on the default bus:
    assurance.evidence-import      {"mode": "full-refresh",
                                    "controls": [...] | "all",
                                    "assess": "changed" | "all"}
                                   "all" runs as a sweep; named controls refresh
                                   only the documents their comments link
    CloudFormation custom resource first run after deploy; puts one full-refresh
                                   request on the bus and answers CloudFormation
    {"mode": "kickstart"}          the same, for Terraform aws_lambda_invocation

Configured from the function's environment:

    ASSURANCE_ENVIRONMENT_ARN   arn:aws:assurance:{region}:{account}:environment/{uuid}
    ASSURANCE_PROJECT           project name
    ASSURANCE_SOURCES_PATH      optional SSM Parameter Store path. Every String
                                parameter directly under it holds source links,
                                one per line; each document is uploaded with
                                linkMode=AUTO
    ASSURANCE_COMMENTS          "on" or "off"; default "on". "off" reads no control
                                comments on a sweep, and then needs
                                ASSURANCE_SOURCES_PATH
    ASSURANCE_FRAMEWORK         framework name; required when comments are on
    ASSURANCE_FRAMEWORK_VERSION framework version; required when comments are on
    ASSURANCE_CONNECTORS        inline JSON, same shape as the CLI's --connectors file
    ASSURANCE_CONTROL_IDS       optional comma-separated controls; default is every control
    ASSURANCE_CONTROL_GROUPS    optional comma-separated control groups; cannot be
                                combined with ASSURANCE_CONTROL_IDS
    ASSURANCE_MAX_WORKERS       default 8
    ASSURANCE_LOG_LEVEL         default INFO; an unknown value falls back to INFO
    ASSURANCE_FONT_DIR          directory holding the DejaVu fonts for PDF rendering
    ASSURANCE_ENDPOINT_URL      optional endpoint override
    ASSURANCE_EVENT_BUS         bus for kickstart requests; default "default"
    AWS_DATA_PATH               the directory ``assurance-evidence-import-model-path`` prints; must
                                be set on the function, not from this module

The bridge keeps no state: ``ASSURANCE_STATE_PREFIX`` from earlier releases is
ignored.
"""

from __future__ import annotations

import base64
import dataclasses
import gzip
import json
import logging
import os
import urllib.request
from typing import Any, Optional

from .bridge import RunReport, run
from .config import (
    Config,
    ConfigError,
    RunOptions,
    Selection,
    Target,
    load_sources_from_ssm,
    sources_path,
)
from .core import SkipReason

log = logging.getLogger("assurance")

#: Level names setLevel accepts. "WARN" and "FATAL" are logging's own aliases.
_LOG_LEVELS = frozenset(
    {"CRITICAL", "FATAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG", "NOTSET"}
)


def _csv(name: str) -> tuple[str, ...]:
    raw = os.environ.get(name, "")
    return tuple(v.strip() for v in raw.split(",") if v.strip())


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(f"{name} is required")
    return value


def comments_enabled() -> bool:
    """Whether a sweep reads control comments. Unset means on, so a function
    deployed by an earlier release keeps its behavior."""
    raw = os.environ.get("ASSURANCE_COMMENTS", "").strip().lower()
    if raw in ("", "on"):
        return True
    if raw == "off":
        return False
    raise ConfigError(f"ASSURANCE_COMMENTS must be 'on' or 'off', got {raw!r}")


def configured_sources_path() -> str:
    """The Parameter Store path of the source links, or "" when none is set."""
    return sources_path(os.environ.get("ASSURANCE_SOURCES_PATH"))


def build_config() -> Config:
    """The configuration every trigger starts from. It carries no source
    links: the handler reads them only for a trigger that collects them, so a
    Parameter Store problem cannot stop a comment event."""
    comments = comments_enabled()
    path = configured_sources_path()
    if not comments and not path:
        raise ConfigError("nothing to collect: ASSURANCE_COMMENTS is off and "
                          "ASSURANCE_SOURCES_PATH is not set")
    target = Target.build(
        environment_arn=_required("ASSURANCE_ENVIRONMENT_ARN"),
        project=_required("ASSURANCE_PROJECT"),
        framework=(_required("ASSURANCE_FRAMEWORK") if comments
                   else os.environ.get("ASSURANCE_FRAMEWORK", "")),
        framework_version=(_required("ASSURANCE_FRAMEWORK_VERSION") if comments
                           else os.environ.get("ASSURANCE_FRAMEWORK_VERSION", "")),
        endpoint_url=os.environ.get("ASSURANCE_ENDPOINT_URL") or None,
    )
    # The scope of a sweep. The subset variables narrow the default
    # all-controls scope. With comments off a sweep reads no comments at all.
    control_ids = _csv("ASSURANCE_CONTROL_IDS")
    control_groups = _csv("ASSURANCE_CONTROL_GROUPS")
    selection: Optional[Selection] = None
    if comments:
        selection = Selection.build(
            control_ids=control_ids,
            control_groups=control_groups,
            all_controls=not control_ids and not control_groups,
        )
    raw = os.environ.get("ASSURANCE_CONNECTORS", "").strip()
    if not raw:
        raise ConfigError("ASSURANCE_CONNECTORS is required; nothing could fetch documents")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ConfigError(f"ASSURANCE_CONNECTORS is not valid JSON: {e}") from e
    connectors = parsed.get("connectors", parsed)
    if not isinstance(connectors, dict) or not connectors:
        raise ConfigError("ASSURANCE_CONNECTORS declares no connectors")

    return Config(
        target=target,
        selection=selection,
        options=RunOptions(max_workers=int(os.environ.get("ASSURANCE_MAX_WORKERS", "8"))),
        connectors=connectors,
    )


def _time_left(context: Any):
    """Seconds left in this invocation, or None outside Lambda."""
    remaining = getattr(context, "get_remaining_time_in_millis", None)
    if remaining is None:
        return None
    return lambda: remaining() / 1000


#: EventBridge source and detail-type of operator and kickstart requests.
EVENT_SOURCE = "assurance.evidence-import"
EVENT_DETAIL_TYPE = "EvidenceImportRequest"
_COMMENT_EVENTS = frozenset({"CreateComment", "UpdateComment"})

#: EventBridge source of an SSM Parameter Store change (a source-list edit).
SSM_EVENT_SOURCE = "aws.ssm"


def comment_keys(event: dict, target: Target) -> list[tuple[str, str]]:
    """(control id, comment id) of the human comments a log subscription
    batch carries for this project and framework.

    The subscription filter already drops other events; this repeats the
    checks so a broader filter, or an organization trail's log group, cannot
    make the function act on another project's comments.
    """
    raw = gzip.decompress(base64.b64decode(event["awslogs"]["data"]))
    batch = json.loads(raw)
    keys: list[tuple[str, str]] = []
    for entry in _obj(batch).get("logEvents") or []:
        try:
            record = json.loads(_obj(entry).get("message") or "")
        except (TypeError, ValueError):
            continue
        # One odd line must not drop the batch: anything that is not a JSON
        # object, at any level read here, is skipped like unparseable text.
        record = _obj(record)
        if record.get("eventSource") != "assurance.amazonaws.com":
            continue
        if record.get("eventName") not in _COMMENT_EVENTS or record.get("errorCode"):
            continue
        if _obj(record.get("userIdentity")).get("invokedBy"):
            continue  # written by the Assurance service itself
        params = _obj(record.get("requestParameters"))
        if params.get("project") != target.project:
            continue
        if (params.get("framework"), params.get("frameworkVersion")) != (
                target.framework, target.framework_version):
            continue
        if not _same_environment(params.get("environmentArn"), target):
            continue
        control = params.get("controlId")
        comment = (_obj(record.get("responseElements")).get("commentId")
                   or params.get("commentId"))
        if (isinstance(control, str) and isinstance(comment, str) and control and comment
                and (control, comment) not in keys):
            keys.append((control, comment))
    return keys


def _obj(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _same_environment(value: Optional[str], target: Target) -> bool:
    # CloudTrail records the ARN as sent, which may be the bare environment id.
    if not value:
        return False
    return value == target.environment_arn or value == target.environment_id


def _bus_request(detail: Any) -> tuple[Optional[tuple[str, ...]], bool]:
    """(control ids or None for every selected control, assess all)."""
    if not isinstance(detail, dict):
        raise ConfigError("request detail must be an object")
    mode = detail.get("mode", "full-refresh")
    if mode != "full-refresh":
        raise ConfigError(f"unknown mode {mode!r}; expected 'full-refresh'")
    controls = detail.get("controls", "all")
    assess = detail.get("assess", "changed")
    if assess not in ("changed", "all"):
        raise ConfigError(f"unknown assess {assess!r}; expected 'changed' or 'all'")
    if controls == "all":
        return None, assess == "all"
    if (not isinstance(controls, list) or not controls
            or not all(isinstance(c, str) and c.strip() for c in controls)):
        raise ConfigError("controls must be \"all\" or a non-empty list of control ids")
    if assess == "all":
        raise ConfigError("assess \"all\" needs controls \"all\"; it starts one "
                          "framework-level assessment")
    return tuple(c.strip() for c in controls), False


def put_request(detail: dict, bus: Optional[str] = None, events_client: Any = None) -> None:
    """Put an operator-style request on the event bus."""
    import boto3

    client = events_client or boto3.client("events")
    r = client.put_events(Entries=[{
        "Source": EVENT_SOURCE,
        "DetailType": EVENT_DETAIL_TYPE,
        "Detail": json.dumps(detail),
        "EventBusName": bus or os.environ.get("ASSURANCE_EVENT_BUS") or "default",
    }])
    if r.get("FailedEntryCount"):
        raise RuntimeError(f"PutEvents rejected the request: {r.get('Entries')}")


def _kickstart(project: str) -> None:
    put_request({"mode": "full-refresh", "project": project, "controls": "all",
                 "assess": "changed", "requestedBy": "kickstart"})


def _answer_cloudformation(event: dict, context: Any, ok: bool, reason: str) -> None:
    """Report to CloudFormation. Must run for every request type, or the
    stack waits up to an hour for an answer."""
    body = json.dumps({
        "Status": "SUCCESS" if ok else "FAILED",
        "Reason": (reason or "see the function's log")[:500],
        "PhysicalResourceId": event.get("PhysicalResourceId") or "assurance-evidence-import-kickstart",
        "StackId": event.get("StackId"),
        "RequestId": event.get("RequestId"),
        "LogicalResourceId": event.get("LogicalResourceId"),
        "NoEcho": False,
        "Data": {},
    }).encode()
    request = urllib.request.Request(
        event["ResponseURL"], data=body, method="PUT",
        headers={"Content-Type": "", "Content-Length": str(len(body))},
    )
    with urllib.request.urlopen(request, timeout=10):  # noqa: S310 - CloudFormation's presigned URL
        pass


def _custom_resource(event: dict, context: Any) -> dict:
    """Kickstart on Create and Update; nothing to do on Delete. The answer is
    always SUCCESS: a failed kickstart must not roll back the deployment,
    because the next sweep does the same work."""
    reason = "no action"
    if event.get("RequestType") in ("Create", "Update"):
        try:
            _kickstart(_required("ASSURANCE_PROJECT"))
            reason = "full-refresh requested"
        except Exception as e:  # noqa: BLE001 - reported, never fails the stack
            log.error("kickstart failed: %s", e)
            reason = f"kickstart failed, the next sweep runs instead: {e}"
    try:
        _answer_cloudformation(event, context, True, reason)
    except Exception as e:  # noqa: BLE001
        log.error("could not answer CloudFormation: %s", e)
    return {"ok": True, "kickstart": reason}


def handler(event: Any = None, context: Any = None) -> dict:
    """Run for one trigger and return the run report. Does not raise on a
    run-level problem."""
    # Validate against a fixed set. setLevel raises ValueError on an unknown
    # name, and this runs before the try blocks below, so a bad
    # ASSURANCE_LOG_LEVEL would otherwise turn a scheduled invocation into a
    # bare Lambda error. Fall back to INFO instead.
    level = os.environ.get("ASSURANCE_LOG_LEVEL", "INFO").strip().upper()
    logging.getLogger("assurance").setLevel(
        level if level in _LOG_LEVELS else "INFO"
    )
    event = event if isinstance(event, dict) else {}

    if event.get("RequestType") and event.get("ResponseURL"):
        return _custom_resource(event, context)

    try:
        config = build_config()
    except Exception as e:
        log.error("configuration rejected: %s", e)
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    trigger = "sweep"
    keys: Optional[list[tuple[str, str]]] = None
    assess_all = False
    # A sweep and a full refresh of every control collect the source links. A
    # comment event and a refresh of named controls ask for their own
    # documents only, so they leave the source links alone.
    path = configured_sources_path()
    collect_sources = bool(path)
    try:
        if event.get("mode") == "kickstart":
            trigger = "kickstart"
            _kickstart(config.target.project)
            log.info("kickstart: full-refresh requested")
            return {"ok": True, "trigger": trigger}
        if "awslogs" in event:
            trigger = "comment"
            collect_sources = False
            keys = comment_keys(event, config.target)
            if not keys:
                log.info("comment event: nothing for this project")
                return {"ok": True, "trigger": trigger, "comments": 0}
        elif event.get("source") == EVENT_SOURCE:
            trigger = "request"
            detail = event.get("detail") or {}
            project = detail.get("project") if isinstance(detail, dict) else None
            if project and project != config.target.project:
                raise ConfigError(f"request names project {project!r}; this function "
                                  f"serves {config.target.project!r}")
            controls, assess_all = _bus_request(detail)
            if controls:
                collect_sources = False
                config = dataclasses.replace(
                    config, selection=Selection.build(control_ids=controls))
        elif event.get("source") == SSM_EVENT_SOURCE:
            trigger = "sources-changed"
            # A broad or shared EventBridge rule must not make the function run
            # on parameter changes outside this deployment's source-links path.
            detail = event.get("detail") if isinstance(event.get("detail"), dict) else {}
            name = str(detail.get("name", ""))
            if not path or not name.startswith(path + "/"):
                raise ConfigError(
                    f"parameter {name!r} is not under ASSURANCE_SOURCES_PATH")
            # The links changed, not the comments: collect the links only.
            config = dataclasses.replace(config, selection=None)
        elif event.get("mode") not in (None, "sweep"):
            raise ConfigError(f"unknown mode {event.get('mode')!r}")
    except Exception as e:
        log.error("event rejected: %s", e)
        return {"ok": False, "trigger": trigger, "error": f"{type(e).__name__}: {e}"}

    # A source list that cannot be read fails the source pass only. The
    # comments of this run are still collected, and the run reports the error.
    sources_error: Optional[str] = None
    if collect_sources:
        try:
            config = dataclasses.replace(config, sources=load_sources_from_ssm(path))
        except Exception as e:  # noqa: BLE001 - reported on the run, never raised
            sources_error = (f"source links under {path} were not read, so none "
                             f"were collected: {type(e).__name__}: {e}")

    try:
        report = run(config, comment_keys=keys, assess_all=assess_all,
                     time_left=_time_left(context))
    except Exception as e:  # noqa: BLE001 - the contract is to return, not raise
        log.error("run failed: %s", e)
        return {"ok": False, "trigger": trigger, "error": f"{type(e).__name__}: {e}"}
    if sources_error:
        report.errors.append(sources_error)

    _log_report(report, trigger)
    out = report.as_dict()
    out["ok"] = not report.errors
    out["trigger"] = trigger
    return out


def _log_report(report: RunReport, trigger: str) -> None:
    for item in report.items:
        record = {
            "control": item.control.control_id if item.control else None,
            "comment": item.comment_id or None,
            "url": item.url, "document": item.document or None,
            "evidenceId": item.evidence_id or None,
            "version": item.evidence_version or None,
        }
        if item.error:
            log.warning("error %s", json.dumps({**record, "error": item.error}))
        elif item.skip and item.skip is not SkipReason.NO_LINK_IN_COMMENT:
            log.info("skip %s", json.dumps({**record, "skip": item.skip.value,
                                            "note": item.skip_note or None}))
        elif item.versioned:
            log.info("new-version %s", json.dumps(record))
        elif item.unchanged:
            log.info("unchanged %s", json.dumps({**record, "linked": list(item.linked) or None}))
        elif item.uploaded:
            log.info("uploaded %s", json.dumps(record))
    for error in report.errors:
        log.warning("run-error %s", error)
    log.info("run %s", json.dumps({
        "trigger": trigger,
        "uploaded": report.uploaded - report.refreshed - report.versioned,
        "versioned": report.versioned,
        "unchanged": report.refreshed,
        "skipped": report.skipped,
        "assessments": len(report.assessments),
        "errors": len(report.errors),
    }))
