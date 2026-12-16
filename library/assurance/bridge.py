"""Bridge: find linked documents, refresh changed ones, assess affected controls.

A document reaches the bridge in one of two ways. A control comment names it,
and the bridge links it to that control. Or it is in the source links, and the
bridge uploads it with linkMode=AUTO so that AWS Assurance picks the controls.

One run handles either the comments an event names (comment mode) or every
comment of the selected controls plus every source link (sweep mode). For each
document it asks the source for the document's version marker and compares it
with the marker stored on the evidence. Nothing is uploaded for an unchanged
document. A changed document is uploaded as a new version of the same evidence
item, which keeps every control link, and every linked control is assessed.

The bridge keeps no state of its own. The marker lives in the evidence
description in Assurance. Once an assessment is started, the Assurance
Evaluator Invoker owns its retries.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import AbstractSet, Any, Callable, Optional, Sequence

from .assurance import (
    AssuranceClient,
    AutoLinkRefused,
    CommentRecord,
    EvidenceState,
    LinkNotAsserted,
    compose_description,
)
from .config import Config, identity_mismatch
from .connectors import build as build_connectors
from .core import Connector, ControlRef, Document, SkipReason, evidence_id_for, key_title

log = logging.getLogger("assurance")

#: URLs in comment free text. Trailing prose punctuation is stripped.
_URL = re.compile(r"https?://[^\s<>\"')\]]+")

#: Seconds kept free at the end of a Lambda run to start assessments.
_TIME_RESERVE_SECONDS = 60

_ASSESSMENT_CONTEXT = ("Evidence collected from linked documents by the "
                       "Assurance evidence import.")


def extract_links(text: str) -> list[str]:
    return [u.rstrip(".,;") for u in _URL.findall(text or "")]


@dataclass
class Item:
    """One document's outcome in the run, for the report."""

    #: The control a comment-driven item is linked to. None for a source-list
    #: item, where no comment names a control and AWS Assurance auto-links.
    control: Optional[ControlRef]
    comment_id: str
    url: str
    document: str = ""
    #: Connector-declared evidence kind, when a connector tags distinct kinds
    #: of evidence; empty for connectors that yield a single document per link.
    evidence_type: str = ""
    skip: Optional[SkipReason] = None
    #: Connector-specific detail behind ``skip``, in the connector's own words.
    skip_note: str = ""
    error: str = ""
    evidence_id: str = ""
    evidence_version: int = 0
    dry_run: bool = False
    #: True when the document matched the evidence on file: no upload.
    unchanged: bool = False
    #: True when this run uploaded a new version of an existing item.
    versioned: bool = False
    #: Controls this run linked the evidence to.
    linked: tuple[str, ...] = ()

    @property
    def uploaded(self) -> bool:
        """True when the document is evidence after this run (uploaded or
        already on file). Dry-run items never count."""
        return bool(self.evidence_id) and not self.dry_run


@dataclass
class RunReport:
    items: list[Item] = field(default_factory=list)
    assessments: dict[str, str] = field(default_factory=dict)  # control_id -> id
    errors: list[str] = field(default_factory=list)

    @property
    def uploaded(self) -> int:
        return sum(1 for i in self.items if i.uploaded)

    @property
    def refreshed(self) -> int:
        """Documents already on file at the same version; nothing uploaded."""
        return sum(1 for i in self.items if i.uploaded and i.unchanged)

    @property
    def versioned(self) -> int:
        return sum(1 for i in self.items if i.versioned)

    @property
    def skipped(self) -> int:
        return sum(1 for i in self.items if i.skip or i.error)

    @property
    def would_upload(self) -> int:
        return sum(1 for i in self.items if i.dry_run and i.evidence_id)

    def as_dict(self) -> dict[str, Any]:
        return {
            "uploaded": self.uploaded,
            "refreshed": self.refreshed,
            "versioned": self.versioned,
            "wouldUpload": self.would_upload,
            "skipped": self.skipped,
            "assessments": self.assessments,
            "errors": self.errors,
            "items": [
                {
                    "control": i.control.control_id if i.control else None,
                    "comment": i.comment_id or None,
                    "url": i.url,
                    "document": i.document,
                    "evidenceType": i.evidence_type or None,
                    "evidenceId": i.evidence_id,
                    "version": i.evidence_version or None,
                    "versioned": i.versioned or None,
                    "linked": list(i.linked) or None,
                    "dryRun": i.dry_run or None,
                    "skip": i.skip.value if i.skip else None,
                    "skipNote": i.skip_note or None,
                    "error": i.error or None,
                }
                for i in self.items
            ],
        }


def run(
    config: Config,
    client: Optional[AssuranceClient] = None,
    connectors: Optional[Sequence[Connector]] = None,
    *,
    comment_keys: Optional[Sequence[tuple[str, str]]] = None,
    assess_all: bool = False,
    time_left: Optional[Callable[[], float]] = None,
) -> RunReport:
    """Refresh linked documents and assess the controls that need it.

    ``comment_keys`` selects comment mode: only those (control id, comment id)
    comments are read, and their controls are assessed even when the document
    was already on file, because the comment is a request to evaluate. The
    source links are not collected in comment mode: a comment event asks for
    its own documents only.

    Without it the run sweeps every comment of the selected controls, when
    ``config.selection`` names any, and every source link. It assesses only
    controls whose evidence changed or was newly linked.

    ``assess_all`` replaces the per-control starts with one framework-level
    StartAssessment, which the service fans out to every control.
    """
    # build connectors before any AWS client so a config mistake fails first
    connectors = connectors if connectors is not None else build_connectors(config.connectors)
    client = client or AssuranceClient(config.target)
    report = RunReport()

    try:
        caller = client.caller_account()
    except Exception as e:
        report.errors.append(f"could not determine caller identity (STS): {e}")
        return report
    refusal = identity_mismatch(config.target, caller)
    if refusal:
        report.errors.append(refusal)
        return report
    if not connectors:
        report.errors.append("no connectors configured; nothing can fetch documents")
        return report

    # 1 -- discover comments. Comment mode reads the comments an event names;
    # sweep reads every comment of the selected controls. A run with no
    # control selection (source links only) skips this entirely.
    comment_mode = comment_keys is not None
    do_comments = comment_mode or config.selection is not None
    comments: list[CommentRecord] = []
    if do_comments and not config.target.has_framework:
        report.errors.append(
            "comments need a framework and a framework version; none is configured")
        return report
    if do_comments:
        if comment_mode:
            comments, failures = client.comments(list(comment_keys or ()))
        else:
            control_ids = client.resolve_controls(
                config.selection.control_ids,
                config.selection.control_groups,
                config.selection.all_controls,
            )
            comments, failures = client.comments_for_controls(
                control_ids, config.options.max_workers)
        report.errors.extend(failures)
    sources = () if comment_mode else tuple(config.sources)
    mode = "comment" if comment_mode else "sweep" if do_comments else "source-only"
    log.info("discovered %d comment(s) (%s mode); %d source link(s)",
             len(comments), mode, len(sources))
    if not do_comments and not sources:
        # An empty source list is the state of a new deployment, not a fault.
        log.info("nothing to collect: no control selection and no source links")
        return report

    # 2 -- group comment links by url, so each document is checked once however
    # many controls link it.
    by_url: dict[str, list[CommentRecord]] = {}
    for comment in comments:
        links = extract_links(comment.text)
        if not links:
            if comment_mode:
                report.items.append(Item(comment.control, comment.comment_id, url="",
                                         skip=SkipReason.NO_LINK_IN_COMMENT))
            continue
        for url in links:
            by_url.setdefault(url, []).append(comment)

    # 2b -- source links. A url a comment of this run names is owned by the
    # comment path, where its control link is explicit; the source pass adds
    # only the other urls. A folder in the source links can still hold a
    # document a comment links: step 3 leaves that document to the comment
    # path too. Two source links can also reach one document (a file and the
    # folder it is in): the first link handles it and the later link leaves
    # it alone. So one document is handled once per run.
    source_urls = [u for u in dict.fromkeys(sources) if u not in by_url]

    # 3 -- refresh each document. Comment-linked documents carry explicit
    # control links; source-list documents upload with linkMode=AUTO. The
    # first document always runs, so a short timeout still makes progress.
    work: set[str] = set()  # controls to assess
    remaining = len(by_url) + len(source_urls)
    processed = 0
    out_of_time = False
    for url, linking in by_url.items():
        if processed > 0 and _low_on_time(time_left):
            out_of_time = True
            break
        report.items.extend(_refresh_link(url, linking, connectors, client, config,
                                          work, owe_all=comment_mode))
        processed += 1
    if not out_of_time:
        # Evidence ids this run has dealt with: the comment path's, then each
        # source link's, so a later link skips them.
        handled = {i.evidence_id for i in report.items if i.evidence_id}
        for url in source_urls:
            if processed > 0 and _low_on_time(time_left):
                out_of_time = True
                break
            try:
                items = _refresh_source_link(url, connectors, client, config, work, handled)
            except AutoLinkRefused as e:
                # The answer is the same for every document, so stop here
                # instead of failing each one with it.
                report.errors.append(
                    "source links stopped: AWS Assurance refused an upload with "
                    f"linkMode=AUTO, and {len(source_urls) - source_urls.index(url)} "
                    f"link(s) were not collected: {e}")
                break
            report.items.extend(items)
            handled.update(i.evidence_id for i in items if i.evidence_id)
            processed += 1
    if out_of_time:
        log.warning("out of time: %d link(s) left for the next run",
                    remaining - processed)

    # 4 -- assess
    if config.options.assess and not config.options.dry_run:
        _assess(work, client, report, assess_all)

    return report


def _refresh_link(
    url: str,
    linking: list[CommentRecord],
    connectors: Sequence[Connector],
    client: AssuranceClient,
    config: Config,
    work: set[str],
    *,
    owe_all: bool,
) -> list[Item]:
    """``owe_all`` assesses every linking control even when the document is
    unchanged and already linked (comment mode)."""
    first = linking[0]
    controls = sorted({c.control.control_id for c in linking})
    connector = next((c for c in connectors if c.matches(url)), None)
    if connector is None:
        return [Item(c.control, c.comment_id, url, skip=SkipReason.UNSUPPORTED_LINK)
                for c in linking]

    settled = _settle_from_probe(connector, url, first, controls, client, config, work,
                                 owe_all)
    if settled is not None:
        return settled

    try:
        documents = list(connector.fetch(url))
    except Exception as e:  # connectors shouldn't raise, but guard anyway
        return [Item(first.control, first.comment_id, url, error=f"{connector.id}: {e}")]
    return [_refresh_document(doc, first, url, controls, client, config, work, owe_all)
            for doc in documents]


def _settle_from_probe(
    connector: Connector,
    url: str,
    first: CommentRecord,
    controls: list[str],
    client: AssuranceClient,
    config: Config,
    work: set[str],
    owe_all: bool,
) -> Optional[list[Item]]:
    """Settle a link from metadata alone when every document it names is on
    file at the current marker. None means fetch.

    All-or-nothing: documents from one url are refreshed together, and a
    partial skip would leave the fetch path re-rendering documents it then
    discards. Dry runs fetch, since a dry run exists to report what would be
    done.
    """
    if config.options.dry_run:
        return None
    probe = getattr(connector, "probe", None)
    if probe is None:
        return None
    try:
        probes = probe(url)
    except Exception:
        return None
    if not probes:
        return None

    states: list[tuple[Any, EvidenceState]] = []
    for p in probes:
        try:
            state = client.evidence(evidence_id_for(p.title))
        except Exception:
            return None  # an unanswerable probe degrades to a fetch
        if state is None or not p.marker or state.marker != p.marker:
            return None
        states.append((p, state))

    items = []
    for p, state in states:
        item = Item(first.control, first.comment_id, url, document=p.title,
                    evidence_id=state.evidence_id, evidence_version=state.version,
                    unchanged=True)
        _follow_rename(state, p.title, client)
        _link_missing(item, state, controls, client, work, owe_all)
        if not item.error:
            _retire_legacy(p.legacy, p.title, state.evidence_id,
                           state.linked | set(item.linked), client, work)
        items.append(item)
    return items


def _refresh_document(
    doc: Document,
    first: CommentRecord,
    url: str,
    controls: list[str],
    client: AssuranceClient,
    config: Config,
    work: set[str],
    owe_all: bool,
) -> Item:
    item = Item(first.control, first.comment_id, url, document=doc.name,
                evidence_type=str(doc.provenance.get("evidence") or ""),
                skip=doc.skip, skip_note=doc.note or "")
    if not doc.accepted:
        return item
    evidence_id = evidence_id_for(doc.name)
    if config.options.dry_run:
        item.dry_run = True
        item.evidence_id = evidence_id
        return item

    try:
        state = client.evidence(evidence_id)
    except Exception as e:
        item.error = f"GetEvidence: {e}"
        return item

    if state is not None and doc.marker and state.marker == doc.marker:
        item.evidence_id, item.evidence_version = state.evidence_id, state.version
        item.unchanged = True
        _follow_rename(state, doc.name, client)
        _link_missing(item, state, controls, client, work, owe_all)
        if not item.error:
            _retire_legacy(doc.legacy_name, doc.name, state.evidence_id,
                           state.linked | set(item.linked), client, work)
        return item

    # New or changed. A first upload adopts the control links of the item the
    # document had under the version-in-title scheme, so the old item is
    # retired instead of left beside the new one.
    legacy = None
    if state is None and doc.legacy_name and doc.legacy_name != doc.name:
        try:
            legacy = client.evidence(f"assurance://{doc.legacy_name}")
        except Exception:
            legacy = None
    previous = state.linked if state is not None else frozenset()
    inherited = legacy.linked if legacy is not None else frozenset()
    targets = sorted(set(controls) | previous | inherited)
    description = compose_description(doc.marker, _provenance(doc))
    try:
        # A new item is created under its name-free title, so its evidence id
        # depends only on the source's identity, then given its readable
        # title. A new version carries the readable title directly.
        item.evidence_id, item.evidence_version = client.put_evidence(
            content=doc.content,
            reference=doc.reference,
            title=doc.name if state is not None else key_title(doc.name),
            mime=doc.mime,
            description=description,
            controls=sorted((set(controls) | inherited) - previous),
            evidence_id=state.evidence_id if state is not None else None,
        )
    except LinkNotAsserted as e:
        item.evidence_id, item.evidence_version = e.evidence_id, e.version
        item.error = f"UpdateEvidence: {e.cause}"
    except Exception as e:
        item.error = f"PutEvidence: {e}"
        return item

    if state is None and key_title(doc.name) != doc.name:
        try:
            client.set_title(item.evidence_id, doc.name)
        except Exception as e:
            log.warning("could not title %s as %s: %s", item.evidence_id, doc.name, e)
    item.versioned = state is not None
    if item.error:
        # The upload stands but the new links did not. Assess only controls
        # whose link carried over to this version; the next run sees the
        # marker unchanged, links the rest and assesses them then. The legacy
        # item keeps its links until the new item has them.
        work.update(previous)
        return item
    item.linked = tuple(sorted(set(controls) - previous))
    work.update(targets)
    _retire_legacy(doc.legacy_name, doc.name, item.evidence_id, set(targets), client, work,
                   legacy=legacy)
    return item


def _retire_legacy(legacy_title: Optional[str], title: str, evidence_id: str,
                   linked: set[str] | frozenset[str], client: AssuranceClient,
                   work: set[str], *, legacy: Optional[EvidenceState] = None) -> None:
    """Move the control links of the document's pre-1.5.0 item (its
    version-in-title name) onto its stable item, then unlink the old one.

    Runs on every refresh, not only the first upload, so a move that failed
    once completes on a later run. An old item with no links left costs one
    read. The old item keeps its links until the stable item has them, so a
    control is never left without the document.
    """
    if not legacy_title or legacy_title == title:
        return
    if legacy is None:
        try:
            legacy = client.evidence(f"assurance://{legacy_title}")
        except Exception:
            return
    if legacy is None or not legacy.linked or legacy.evidence_id == evidence_id:
        return
    moving = sorted(legacy.linked - set(linked))
    try:
        client.link_evidence(evidence_id, moving)
        client.unlink_evidence(legacy.evidence_id, sorted(legacy.linked))
    except Exception as e:
        log.warning("could not retire %s yet: %s", legacy.evidence_id, e)
        return
    work.update(moving)
    log.info("retired %s: links moved to %s", legacy.evidence_id, evidence_id)


def _follow_rename(state: EvidenceState, title: str, client: AssuranceClient) -> None:
    """Keep the item's title in step with a document renamed at the source."""
    if state.title and state.title != title:
        try:
            client.set_title(state.evidence_id, title)
            log.info("renamed %s to %s", state.evidence_id, title)
        except Exception as e:
            log.warning("could not rename %s: %s", state.evidence_id, e)


def _link_missing(item: Item, state: EvidenceState, controls: list[str],
                  client: AssuranceClient, work: set[str], owe_all: bool) -> None:
    """Link an unchanged item to controls it is not linked to yet, and assess
    those controls (every linking control with ``owe_all``)."""
    missing = sorted(set(controls) - state.linked)
    if missing:
        try:
            client.link_evidence(state.evidence_id, missing)
            item.linked = tuple(missing)
            log.info("linked %s to %s", state.evidence_id, ",".join(missing))
        except Exception as e:
            item.error = f"UpdateEvidence: {e}"
            missing = []
    work.update(missing)
    if owe_all and not item.error:
        work.update(controls)


def _assess(work: set[str], client: AssuranceClient, report: RunReport,
            assess_all: bool) -> None:
    """Start the assessments this run owes. Once Assurance accepts a start,
    its Evaluator Invoker queues and retries the run. botocore retries a
    throttled call; a call that still fails is reported, not retried later."""
    if assess_all:
        try:
            report.assessments["*"] = client.start_framework_assessment()
        except Exception as e:
            report.errors.append(f"StartAssessment(framework): {e}")
        return
    for control in sorted(work):
        try:
            report.assessments[control] = client.start_assessment(
                control, context=_ASSESSMENT_CONTEXT)
        except Exception as e:  # per-control isolation
            report.errors.append(f"StartAssessment({control}): {e}")


def _low_on_time(time_left: Optional[Callable[[], float]]) -> bool:
    return time_left is not None and time_left() < _TIME_RESERVE_SECONDS


def _refresh_source_link(url: str, connectors: Sequence[Connector],
                         client: AssuranceClient, config: Config,
                         work: set[str],
                         handled: AbstractSet[str] = frozenset()) -> list[Item]:
    """Refresh a source link: upload each new or changed document with
    linkMode=AUTO and let AWS Assurance link it. No comment names it and no
    control is named. ``handled`` holds the evidence ids this run already
    dealt with, on the comment path or through an earlier source link; those
    documents are left alone. Raises AutoLinkRefused when the service refuses
    linkMode=AUTO for a reason that holds for every document."""
    connector = next((c for c in connectors if c.matches(url)), None)
    if connector is None:
        return [Item(None, "", url, skip=SkipReason.UNSUPPORTED_LINK)]
    settled = _settle_source_from_probe(connector, url, client, config, handled)
    if settled is not None:
        return settled
    try:
        documents = list(connector.fetch(url))
    except Exception as e:  # connectors shouldn't raise, but guard anyway
        return [Item(None, "", url, error=f"{connector.id}: {e}")]
    return [_refresh_source_document(doc, url, client, config, work) for doc in documents
            if not (doc.accepted and evidence_id_for(doc.name) in handled)]


def _settle_source_from_probe(connector: Connector, url: str,
                              client: AssuranceClient, config: Config,
                              handled: AbstractSet[str] = frozenset()) -> Optional[list[Item]]:
    """Settle a source link from metadata alone when every document it names
    is on file at the current marker, or was already handled in this run.
    None means fetch. Mirrors ``_settle_from_probe`` without the
    control-link bookkeeping."""
    if config.options.dry_run:
        return None
    probe = getattr(connector, "probe", None)
    if probe is None:
        return None
    try:
        probes = probe(url)
    except Exception:
        return None
    if not probes:
        return None
    states: list[tuple[Any, EvidenceState]] = []
    for p in probes:
        if evidence_id_for(p.title) in handled:
            continue
        try:
            state = client.evidence(evidence_id_for(p.title))
        except Exception:
            return None
        if state is None or not p.marker or state.marker != p.marker:
            return None
        states.append((p, state))
    items = []
    for p, state in states:
        item = Item(None, "", url, document=p.title, evidence_id=state.evidence_id,
                    evidence_version=state.version, unchanged=True)
        _follow_rename(state, p.title, client)
        items.append(item)
    return items


def _refresh_source_document(doc: Document, url: str, client: AssuranceClient,
                             config: Config, work: set[str]) -> Item:
    """Upload one source-link document if new or changed, with linkMode=AUTO.
    Mirrors ``_refresh_document`` without naming controls and without legacy
    retirement.

    A new document starts no assessment: its links do not exist until AWS
    Assurance has analyzed it. A changed document is assessed against the
    controls it is already linked to, as on the comment path. Without that, a
    document that a comment also names would get its new version here and
    the control would never be assessed against it, because the next sweep
    finds the marker unchanged."""
    item = Item(None, "", url, document=doc.name,
                evidence_type=str(doc.provenance.get("evidence") or ""),
                skip=doc.skip, skip_note=doc.note or "")
    if not doc.accepted:
        return item
    evidence_id = evidence_id_for(doc.name)
    if config.options.dry_run:
        item.dry_run = True
        item.evidence_id = evidence_id
        return item
    try:
        state = client.evidence(evidence_id)
    except Exception as e:
        item.error = f"GetEvidence: {e}"
        return item
    if state is not None and doc.marker and state.marker == doc.marker:
        item.evidence_id, item.evidence_version = state.evidence_id, state.version
        item.unchanged = True
        _follow_rename(state, doc.name, client)
        return item
    description = compose_description(doc.marker, _provenance(doc))
    try:
        item.evidence_id, item.evidence_version = client.put_evidence(
            content=doc.content,
            reference=doc.reference,
            title=doc.name if state is not None else key_title(doc.name),
            mime=doc.mime,
            description=description,
            controls=[],
            evidence_id=state.evidence_id if state is not None else None,
            auto_link=True,
        )
    except AutoLinkRefused:
        raise
    except Exception as e:
        item.error = f"PutEvidence: {e}"
        return item
    if state is None and key_title(doc.name) != doc.name:
        try:
            client.set_title(item.evidence_id, doc.name)
        except Exception as e:
            log.warning("could not title %s as %s: %s", item.evidence_id, doc.name, e)
    item.versioned = state is not None
    if state is not None:
        work.update(state.linked)
    return item


def _provenance(doc: Document) -> str:
    parts = [f"{k}={v}" for k, v in doc.provenance.items() if v is not None]
    return " ".join(parts)
