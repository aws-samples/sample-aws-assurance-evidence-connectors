"""Assurance API client."""

from __future__ import annotations

import concurrent.futures as futures
import logging
import re
from dataclasses import dataclass
from typing import Any, Iterator, Optional

from botocore.exceptions import ClientError

from .config import Target
from .core import MAX_BATCH_COMMENT_KEYS, ControlRef, LinkMode

log = logging.getLogger("assurance")


#: The service's own identity in ``Comment.addedBy``. Comments with this
#: author are skipped.
_SERVICE_PRINCIPAL = "Assurance"


@dataclass(frozen=True)
class CommentRecord:
    control: ControlRef
    comment_id: str
    text: str
    added_by: Optional[str] = None


class LinkNotAsserted(Exception):
    """The evidence was uploaded, but linking it to the control failed."""

    def __init__(self, evidence_id: str, version: int, cause: Exception) -> None:
        super().__init__(f"{evidence_id}: {cause}")
        self.evidence_id = evidence_id
        self.version = version
        self.cause = cause


class AutoLinkRefused(Exception):
    """AWS Assurance refused an upload with ``linkMode=AUTO`` for a reason
    that is the same for every document: auto-linking is not available for the
    account, or the caller may not use it. The caller stops its source-link
    pass instead of failing each document with the same answer."""


class DiscoveryFailures(list):
    """Human-readable discovery failures, plus the controls they affect.

    A control listed in ``control_ids`` may be missing comments this run, so
    its watermark must not advance.
    """

    def __init__(self) -> None:
        super().__init__()
        self.control_ids: set[str] = set()
        #: (control id, comment id) pairs that could not be read. Only these
        #: comments are held back; the rest of the control moves on.
        self.comment_keys: set[tuple[str, str]] = set()


class AssuranceClient:
    def __init__(self, target: Target, boto3_session: Any = None) -> None:
        import boto3

        self.target = target
        session = boto3_session or boto3
        # The endpoint is assurance.{region}.api.aws and is passed explicitly.
        endpoint = target.endpoint_url or f"https://assurance.{target.region}.api.aws"
        self._api = session.client(
            "assurance", region_name=target.region, endpoint_url=endpoint
        )
        self._sts = session.client("sts", region_name=target.region)

    # -- identity -------------------------------------------------------------

    def caller_account(self) -> str:
        return self._sts.get_caller_identity()["Account"]

    # -- control enumeration ---------------------------------------------------

    def _pages(self, op: Any, result_key: str, **kwargs: Any) -> Iterator[dict]:
        """Follow nextToken to exhaustion. All list calls go through here so
        no result is dropped past the first page."""
        token: Optional[str] = None
        while True:
            kw = dict(kwargs)
            if token:
                kw["nextToken"] = token
            r = op(**kw)
            yield from r.get(result_key, [])
            token = r.get("nextToken")
            if not token:
                return

    def control_groups(self) -> list[str]:
        return [
            g["controlId"]
            for g in self._pages(
                self._api.list_control_groups,
                "controlGroups",
                environmentArn=self.target.environment_arn,
                framework=self.target.framework,
                frameworkVersion=self.target.framework_version,
                maxResults=50,
            )
        ]

    def controls_in_group(self, group_id: str) -> list[str]:
        return [
            c["controlId"]
            for c in self._pages(
                self._api.list_controls,
                "controls",
                environmentArn=self.target.environment_arn,
                framework=self.target.framework,
                frameworkVersion=self.target.framework_version,
                controlGroupId=group_id,
                maxResults=100,
            )
        ]

    def resolve_controls(
        self,
        control_ids: tuple[str, ...],
        control_groups: tuple[str, ...],
        all_controls: bool,
    ) -> list[str]:
        """Resolve the selection to a list of control ids. Exactly one
        selection mode must be set; checked here as well as in Selection
        because this is public API."""
        if sum([bool(control_ids), bool(control_groups), all_controls]) != 1:
            raise ValueError(
                "choose exactly one of control_ids, control_groups, all_controls"
            )
        if control_ids:
            return list(control_ids)
        groups = list(control_groups) if control_groups else self.control_groups()
        out: list[str] = []
        for g in groups:
            out += self.controls_in_group(g)
        return out

    # -- comments ---------------------------------------------------------------

    def comments_for_controls(
        self, control_ids: list[str], max_workers: int = 8
    ) -> tuple[list[CommentRecord], list[str]]:
        """Two-hop read: fan out ListComments, then batch the content fetch.

        Returns ``(records, failures)`` where failures are human-readable
        per-control errors. A throttle or 403 on one control does not abort
        the sweep; the failure is returned rather than dropped.

        Only candidate evidence submissions are returned, judged solely on
        authorship: comments the service itself authored are skipped, so they
        do not produce a ``NO_LINK_IN_COMMENT`` skip on every run.

        Filter on ``addedBy`` only; do not drop task-scoped comments. A
        customer reply on a task (with a Drive link, say) must be read.

        Filtering here rather than in the bridge keeps ``addedBy`` and
        ``taskId``, which are Assurance vocabulary, out of the orchestrator.
        """
        failures = DiscoveryFailures()

        def one(cid: str) -> list[dict[str, str]]:
            try:
                return [
                    {
                        "framework": self.target.framework,
                        "frameworkVersion": self.target.framework_version,
                        "controlId": cid,
                        "commentId": s["commentId"],
                    }
                    for s in self._pages(
                        self._api.list_comments,
                        "comments",
                        environmentArn=self.target.environment_arn,
                        project=self.target.project,
                        framework=self.target.framework,
                        frameworkVersion=self.target.framework_version,
                        controlId=cid,
                    )
                ]
            except Exception as e:
                failures.append(f"ListComments({cid}): {e}")
                failures.control_ids.add(cid)
                return []

        keys: list[dict[str, str]] = []
        with futures.ThreadPoolExecutor(min(max_workers, max(1, len(control_ids)))) as ex:
            for batch in ex.map(one, control_ids):
                keys += batch

        records: list[CommentRecord] = []
        ignored = 0
        for chunk in _chunks(keys, MAX_BATCH_COMMENT_KEYS):
            try:
                r = self._api.batch_get_comment(
                    environmentArn=self.target.environment_arn,
                    project=self.target.project,
                    keys=chunk,
                )
            except Exception as e:
                failures.append(f"BatchGetComment({len(chunk)} keys): {e}")
                failures.comment_keys.update((k["controlId"], k["commentId"]) for k in chunk)
                continue
            # per-key failures come back in `errors`
            for err in r.get("errors", []):
                k = err.get("key", {})
                failures.append(
                    f"BatchGetComment {k.get('controlId')}/{k.get('commentId')}: "
                    f"{err.get('code')} {err.get('message')}"
                )
                if k.get("controlId") and k.get("commentId"):
                    failures.comment_keys.add((k["controlId"], k["commentId"]))
                elif k.get("controlId"):
                    failures.control_ids.add(k["controlId"])
            for c in r.get("comments", []):
                cid, cmid = c.get("controlId"), c.get("commentId")
                if not (cid and cmid):
                    failures.append(f"BatchGetComment: malformed comment entry {c!r}")
                    if cid:
                        failures.control_ids.add(cid)
                    continue
                # Drop service-authored comments. Exact match, not a prefix:
                # a customer whose name merely contains the principal must
                # not be filtered out.
                if (c.get("addedBy") or "") == _SERVICE_PRINCIPAL:
                    ignored += 1
                    continue
                records.append(
                    CommentRecord(
                        control=ControlRef(
                            self.target.framework,
                            self.target.framework_version,
                            cid,
                        ),
                        comment_id=cmid,
                        text=c.get("content") or c.get("detail") or "",
                        added_by=c.get("addedBy"),
                    )
                )
        if ignored:
            log.info("ignored %d service-authored comment(s)", ignored)
        return records, failures

    def comments(self, keys: list[tuple[str, str]]) -> tuple[list[CommentRecord], list[str]]:
        """Read specific comments by (control id, comment id), dropping
        service-authored ones. Used when an event names the comment."""
        failures: list[str] = []
        records: list[CommentRecord] = []
        api_keys = [
            {"framework": self.target.framework,
             "frameworkVersion": self.target.framework_version,
             "controlId": cid, "commentId": cmid}
            for cid, cmid in keys
        ]
        for chunk in _chunks(api_keys, MAX_BATCH_COMMENT_KEYS):
            try:
                r = self._api.batch_get_comment(
                    environmentArn=self.target.environment_arn,
                    project=self.target.project,
                    keys=chunk,
                )
            except Exception as e:
                failures.append(f"BatchGetComment({len(chunk)} keys): {e}")
                continue
            for err in r.get("errors", []):
                k = err.get("key", {})
                failures.append(
                    f"BatchGetComment {k.get('controlId')}/{k.get('commentId')}: "
                    f"{err.get('code')} {err.get('message')}"
                )
            for c in r.get("comments", []):
                if (c.get("addedBy") or "") == _SERVICE_PRINCIPAL:
                    continue
                if not (c.get("controlId") and c.get("commentId")):
                    continue
                records.append(CommentRecord(
                    control=ControlRef(self.target.framework,
                                       self.target.framework_version, c["controlId"]),
                    comment_id=c["commentId"],
                    text=c.get("content") or c.get("detail") or "",
                    added_by=c.get("addedBy"),
                ))
        return records, failures

    # -- evidence ---------------------------------------------------------------

    def evidence(self, evidence_id: str) -> Optional[EvidenceState]:
        """The latest version of an evidence item, or None when absent."""
        try:
            r = self._api.get_evidence(
                environmentArn=self.target.environment_arn,
                project=self.target.project,
                evidenceId=evidence_id,
            )
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                return None
            raise
        linked = {
            ref["controlId"]
            for ref in r.get("linkedControls") or []
            if ref.get("controlId")
            and ref.get("framework") == self.target.framework
            and ref.get("frameworkVersion") == self.target.framework_version
        }
        description = r.get("description") or ""
        return EvidenceState(
            evidence_id=r.get("evidenceId") or evidence_id,
            version=int(r.get("version") or 0),
            title=r.get("title") or "",
            description=description,
            marker=parse_marker(description),
            linked=frozenset(linked),
        )

    def link_evidence(self, evidence_id: str, controls: list[str]) -> None:
        """Attach existing evidence to controls. Idempotent; does not bump
        the version or touch the evidence bytes."""
        if not controls:
            return
        self._api.update_evidence(
            environmentArn=self.target.environment_arn,
            project=self.target.project,
            evidenceId=evidence_id,
            addControlReferenceLinks=[self._ref(c) for c in controls],
        )

    def unlink_evidence(self, evidence_id: str, controls: list[str]) -> None:
        """Detach evidence from controls (used once, to retire legacy items)."""
        if not controls:
            return
        self._api.update_evidence(
            environmentArn=self.target.environment_arn,
            project=self.target.project,
            evidenceId=evidence_id,
            removeControlReferenceLinks=[self._ref(c) for c in controls],
        )

    def set_title(self, evidence_id: str, title: str) -> None:
        """Rename an item. Its evidence id does not change."""
        self._api.update_evidence(
            environmentArn=self.target.environment_arn,
            project=self.target.project,
            evidenceId=evidence_id,
            title=title,
        )

    def put_evidence(
        self,
        *,
        content: Optional[bytes],
        reference: Optional[str],
        title: str,
        mime: str,
        description: str,
        controls: list[str],
        evidence_id: Optional[str] = None,
        auto_link: bool = False,
    ) -> tuple[str, int]:
        """Upload evidence. With ``evidence_id`` the upload is a new version of
        that item, which keeps every control link of the previous version.

        ``auto_link`` uploads with ``linkMode=AUTO`` and no control references:
        AWS Assurance analyzes the content and links the controls it is
        relevant to. It is how source-list documents are uploaded, where no
        comment names a control. An account without auto-linking refuses
        ``linkMode`` with AccessDeniedException ("not available for this
        account"). The default comment-driven path names the controls
        explicitly with ``controlReferences`` instead.
        """
        kwargs: dict[str, Any] = dict(
            environmentArn=self.target.environment_arn,
            project=self.target.project,
            title=title,
            description=description,
        )
        if auto_link:
            kwargs["linkMode"] = LinkMode.AUTO.value
        else:
            kwargs["controlReferences"] = [self._ref(c) for c in controls]
        if evidence_id:
            kwargs["evidenceId"] = evidence_id
        if content is not None:
            kwargs["content"] = content
            kwargs["contentMIMEType"] = mime
        else:
            kwargs["reference"] = reference
        try:
            r = self._api.put_evidence(**kwargs)
        except ClientError as e:
            if auto_link and e.response.get("Error", {}).get("Code") == "AccessDeniedException":
                raise AutoLinkRefused(str(e)) from e
            raise
        # The comment-driven path re-states the control links after upload, so
        # an existing item stays linked to these controls. A failed
        # UpdateEvidence does not undo the upload: the bytes are already
        # stored. It raises LinkNotAsserted with the evidence id, so the caller
        # keeps the upload and the link is retried on the next run. The
        # auto-link path has no controls to re-state; AWS Assurance links it
        # after analysis.
        if not auto_link:
            try:
                self.link_evidence(r["evidenceId"], controls)
            except Exception as e:  # noqa: BLE001 - the upload stands; link retried
                raise LinkNotAsserted(r["evidenceId"], r["version"], e) from e
        return r["evidenceId"], r["version"]

    def _ref(self, control_id: str) -> dict[str, str]:
        return ControlRef(self.target.framework, self.target.framework_version,
                          control_id).as_api()

    # -- assessment ---------------------------------------------------------------

    def start_assessment(self, control_id: str, context: str) -> str:
        r = self._api.start_assessment(
            environmentArn=self.target.environment_arn,
            framework=self.target.framework,
            frameworkVersion=self.target.framework_version,
            project=self.target.project,
            controlId=control_id,
            context=context,
        )
        return r["assessmentId"]

    def start_framework_assessment(self) -> str:
        """One call that assesses every control of the framework. The service
        fans it out to one assessment per eligible control."""
        r = self._api.start_assessment(
            environmentArn=self.target.environment_arn,
            framework=self.target.framework,
            frameworkVersion=self.target.framework_version,
            project=self.target.project,
        )
        return r.get("assessmentId") or "framework"


# -- evidence description ----------------------------------------------------
#
# The description of each evidence version starts with the bridge's field
#
#   marker=<source version>   what was uploaded; an unchanged marker means no upload
#
# followed by the connector's provenance. It leads so the 1,024-character limit
# never cuts it.

DESCRIPTION_LIMIT = 1024
_MARKER = re.compile(r"(?:^|\s)marker=(\S+)")


def parse_marker(description: str) -> Optional[str]:
    m = _MARKER.search(description or "")
    return m.group(1) if m else None


def compose_description(marker: Optional[str], provenance: str) -> str:
    """The marker first, provenance after, bounded to the service limit."""
    head = [f"marker={_token(marker)}"] if marker else []
    return " ".join(head + ([provenance] if provenance else []))[:DESCRIPTION_LIMIT]


def _token(value: str) -> str:
    """Whitespace would break parsing; it never occurs in source version
    markers, but never let it through."""
    return re.sub(r"\s", "_", str(value))


@dataclass(frozen=True)
class EvidenceState:
    evidence_id: str
    version: int
    title: str
    description: str
    marker: Optional[str]
    #: Control ids in this framework the item is linked to.
    linked: frozenset[str]


def _chunks(items: list, size: int) -> Iterator[list]:
    for i in range(0, len(items), size):
        yield items[i : i + size]
