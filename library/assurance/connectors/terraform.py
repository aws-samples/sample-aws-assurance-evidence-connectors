"""HCP Terraform (Terraform Cloud) change-management connector.

HCP is the HashiCorp Cloud Platform; HCP Terraform is HashiCorp's hosted
Terraform service, formerly Terraform Cloud. Terraform Enterprise is the
self-hosted edition and answers the same API.

A customer pastes an organization or workspace link from HCP Terraform
(``app.terraform.io``) or Terraform Enterprise. This connector turns the link
into HTML evidence for change-management and infrastructure-as-code controls:

- Workspace settings (execution mode, VCS-driven, auto-apply, Terraform
  version, drift settings) — evidence that infrastructure change is governed.
- The policy results of the most recent run that completed its plan — from
  both sources HCP has: legacy Sentinel policy checks
  (``/runs/{id}/policy-checks``) and policy evaluations for OPA and
  agent-based Sentinel (``/runs/{id}/task-stages`` →
  ``/task-stages/{id}/policy-evaluations``) — evidence that policy gates run
  on changes.
- Recent run history (who queued each run, its trigger and configuration
  source, how it ended — applied with or without a confirmation, nothing to
  apply, discarded, errored, canceled — and the plan's resource
  additions/changes/destructions) — evidence of the change-management trail.
  For a manually confirmed run, who confirmed it is read from the run's
  ``confirmed`` event actor; it is shown only when HCP returns one.

Deliberately NEVER read: state versions and variables. State files and
variable values can contain secrets, so they are out of scope by design.

Errors are split in two. A transient one (a rate limit, an unreachable host,
a 5xx that outlasted the retries) fails the whole link: nothing from it
uploads, so the bridge retries the link on the next poll and no document is
uploaded with a passing failure baked into its body. A stable one (403/404,
another 4xx, a malformed or oversized response) recurs on every poll, so it
is reported on the document it affects and the rest of the link still
uploads.

Uses ``urllib`` only (no new dependency-license review),
deterministic HTML with a content digest as the version, ``fetch`` never
raises, 403 reported as "unknown" rather than "not configured", auth stripped
on cross-host redirects, and a 429 not retried within the run.
"""

from __future__ import annotations

import hashlib
import html
import http.client
import json
import random
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator, Mapping, Optional

from ..config import ConfigError, connector_settings, resolve_secret
from ..core import (
    MAX_EVIDENCE_BYTES,
    Document,
    SkipReason,
    sanitize_title,
    stable_title,
)

#: JSON body cap. Same reasoning as the GitHub connector: bound a pathological
#: response without rejecting legal content early.
API_JSON_CAP = 4 * MAX_EVIDENCE_BYTES

#: How many recent runs to include in the change-management trail. The runs
#: endpoint is paged; we read the first page only — the control cares about the
#: recent trail, not the full history of the workspace.
RUN_HISTORY_LIMIT = 20

#: Most runs whose policy results are requested while looking for the one to
#: show. Runs whose relationships already say they have no result cost
#: nothing and do not count.
POLICY_RUN_FETCH_LIMIT = 5

#: Most task stages per run whose policy evaluations are read (one request
#: each). A run has at most one stage per phase, so this is never reached in
#: practice; it only bounds a pathological response.
TASK_STAGE_LIMIT = 10

#: Run statuses in which the policy stage may still be running. A run in one
#: of these is passed over when choosing the run whose policy results are
#: shown, so a link posted mid-run does not record a half-finished check.
_POLICY_PENDING_STATUSES = frozenset({
    "pending", "fetching", "fetching_completed", "queuing", "plan_queued",
    "pre_plan_running", "pre_plan_completed", "planning", "cost_estimating",
    "policy_checking", "post_plan_running",
})

#: ``/app/<segment>`` routes that are product pages, never an organization
#: (account settings and the organization list).
_RESERVED_APP_SEGMENTS = frozenset({"settings", "organizations"})
#: Most manually confirmed runs whose confirmer is looked up (one request each).
CONFIRMER_LOOKUP_LIMIT = 5


class NotVisible(Exception):
    """403 or 404 — missing and forbidden are one outcome at the base case.

    Subclassed so a caller that can act on the distinction may catch the
    specific case, while callers that cannot still catch ``NotVisible`` and
    treat both the same.
    """


class Forbidden(NotVisible):
    """403 — authenticated but not permitted (e.g. a token without read on the
    resource). Never read as 'not configured'."""


class NotFound(NotVisible):
    """404 — the resource does not exist. For a resource the token cannot see,
    HCP may also answer 404, so this is not proof of absence unless access to
    the parent was already established."""


class Unauthorized(Exception):
    """401: the token itself was rejected (invalid, expired or revoked).

    Not a ``NotVisible``: this is a configuration problem that affects every
    link, not a gap on one workspace, so it must not read as "not found or
    not visible".
    """


class ResponseTooLarge(Exception):
    """The response body exceeded the caller's cap before being fully read."""


class Unreachable(Exception):
    """The API host could not be reached after the retries ran out.

    Raised for connection-phase failures (DNS, refused or reset connection,
    TLS handshake, proxy) and read-phase failures (timeout, reset, incomplete
    read) — every transport error that is not an ``HTTPError``. ``reason`` is
    the short cause, safe to show: it names the host and the socket error,
    never the token.
    """

    def __init__(self, url: str, reason: str) -> None:
        super().__init__(url)
        self.reason = reason


def _reason(e: BaseException) -> str:
    """A short, token-free cause for a transport error."""
    cause = getattr(e, "reason", None) or e
    return (str(cause) or type(cause).__name__)[:120]


def _is_permanent_transport_error(e: BaseException) -> bool:
    """A failure that recurs on every attempt, so retrying only adds delay.

    A certificate that fails verification will fail again a second later.
    """
    return isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError)


class MalformedResponse(Exception):
    """A JSON:API endpoint answered with something other than the expected
    shape. Not a ``NotVisible``: reporting it as a permission outcome would
    name the wrong cause. Raised rather than yielded so a ``{"errors": …}``
    body cannot pass through as a fabricated finding."""


class RateLimited(Exception):
    """HCP Terraform reported a rate limit (429). Not retried within the run;
    the link is skipped and the next scheduled run tries it again.

    The token is the customer's, used against the customer's own organization,
    so the accepted trade is the same as the GitHub connector: a limit that
    would clear in seconds becomes a skip, and the poller picks it up next
    time, with the cause named in the run report.
    """

    def __init__(self, url: str, reset: Optional[str] = None) -> None:
        super().__init__(url)
        self.reset = reset


class HttpStatusError(Exception):
    """An HTTP status with no more specific type: a 4xx other than 401, 403,
    404 and 429, or a 5xx that was still failing after the retries.

    Keeps the status so the note can name what happened instead of guessing.
    """

    def __init__(self, url: str, status: int) -> None:
        super().__init__(f"HTTP {status}")
        self.url = url
        self.status = status

    @property
    def transient(self) -> bool:
        return self.status >= 500


def _is_transient(e: BaseException) -> bool:
    """Whether ``e`` may clear by the next poll without anything changing.

    Transient failures fail the whole link (see the module docstring); every
    other failure is stable and is reported on the document it affects.
    """
    if isinstance(e, (RateLimited, Unreachable)):
        return True
    return isinstance(e, HttpStatusError) and e.transient


#: Failures that are reported on the document they affect. A transient
#: ``HttpStatusError`` (5xx) is caught with these and re-raised.
_DOCUMENT_ERRORS = (NotVisible, ResponseTooLarge, MalformedResponse,
                    ValueError, HttpStatusError)


class _StripAuthOnCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    """Drop Authorization when a redirect leaves the host or downgrades to http.

    HCP responses should not redirect cross-host, but a defensive strip costs
    nothing and keeps the bearer token off any third party a redirect names.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        old = urllib.parse.urlsplit(req.full_url)
        nxt = urllib.parse.urlsplit(newurl)
        downgrade = old.scheme == "https" and nxt.scheme != "https"
        if nxt.netloc != old.netloc or downgrade:
            new.remove_header("Authorization")
        return new


class TerraformSession:
    """Authenticated HCP Terraform JSON:API client with bounded retry.

    Reads only. Follows ``links.next`` pagination to a bounded page count.
    """

    def __init__(self, api_base: str, token: str, timeout: float = 30.0) -> None:
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout
        self._auth = f"Bearer {token}"

    def get_json(
        self, path_or_url: str, max_bytes: Optional[int] = API_JSON_CAP
    ) -> Any:
        blob, _ = self._get(path_or_url, max_bytes)
        return json.loads(blob)

    def get_data(self, path: str) -> Any:
        """Return the JSON:API ``data`` member, or raise ``MalformedResponse``."""
        doc = self.get_json(path)
        if not isinstance(doc, dict) or "data" not in doc:
            raise MalformedResponse(path)
        return doc["data"]

    def get_collection(self, path: str, limit: int) -> list:
        """Return up to ``limit`` items from a JSON:API list endpoint.

        Follows ``links.next`` but stops once ``limit`` items are collected, so
        a workspace with a long run history does not pull every page.
        """
        items: list = []
        url: Optional[str] = self._url(path)
        while url and len(items) < limit:
            doc = self.get_json(url)
            if not isinstance(doc, dict):
                raise MalformedResponse(url)
            data = doc.get("data")
            if not isinstance(data, list):
                raise MalformedResponse(url)
            before = len(items)
            items.extend(data)
            links = doc.get("links") or {}
            next_url = self._same_origin(
                links.get("next") if isinstance(links, dict) else None)
            # A page that adds nothing (empty, or next pointing back at
            # itself) would otherwise loop until the function times out.
            url = next_url if len(items) > before else None
        return items[:limit]

    def get_collection_included(
        self, path: str, limit: int
    ) -> tuple[list, dict[tuple[str, str], Mapping[str, Any]]]:
        """Like ``get_collection``, plus the JSON:API ``included`` resources.

        Returns ``(items, included)`` where ``included`` maps ``(type, id)`` to
        the resource, so a relationship such as ``created-by`` can be resolved
        without one extra request per item.
        """
        items: list = []
        included: dict[tuple[str, str], Mapping[str, Any]] = {}
        url: Optional[str] = self._url(path)
        while url and len(items) < limit:
            doc = self.get_json(url)
            if not isinstance(doc, dict):
                raise MalformedResponse(url)
            data = doc.get("data")
            if not isinstance(data, list):
                raise MalformedResponse(url)
            before = len(items)
            items.extend(data)
            for inc in doc.get("included") or []:
                if isinstance(inc, dict) and inc.get("type") and inc.get("id"):
                    included[(str(inc["type"]), str(inc["id"]))] = inc
            links = doc.get("links") or {}
            next_url = self._same_origin(
                links.get("next") if isinstance(links, dict) else None)
            url = next_url if len(items) > before else None
        return items[:limit], included

    # -- internals -----------------------------------------------------------

    def _same_origin(self, url: Optional[str]) -> Optional[str]:
        """``url`` if it is on the API host over https, else None.

        A ``links.next`` is followed with the bearer token, so one pointing
        anywhere else ends pagination instead of sending the token there.
        """
        if not url:
            return None
        nxt = urllib.parse.urlsplit(self._url(url))
        base = urllib.parse.urlsplit(self.api_base)
        if nxt.scheme != "https" or nxt.netloc.lower() != base.netloc.lower():
            return None
        return url

    def _url(self, path_or_url: str) -> str:
        return (path_or_url if path_or_url.startswith("http")
                else f"{self.api_base}{path_or_url}")

    def _get(self, path_or_url: str, max_bytes: Optional[int]):
        url = self._url(path_or_url)
        last: Exception = RuntimeError("no attempt made")
        for attempt in range(3):
            req = urllib.request.Request(url)
            req.add_header("Authorization", self._auth)
            req.add_header("Content-Type", "application/vnd.api+json")
            try:
                opener = urllib.request.build_opener(_StripAuthOnCrossHostRedirect)
                with opener.open(req, timeout=self.timeout) as r:
                    if max_bytes is None:
                        return r.read(), r.headers
                    blob = r.read(max_bytes + 1)
                    if len(blob) > max_bytes:
                        raise ResponseTooLarge(url)
                    return blob, r.headers
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    raise RateLimited(
                        url, (e.headers or {}).get("X-RateLimit-Reset")) from e
                if e.code == 404:
                    raise NotFound(url) from e
                if e.code == 401:
                    raise Unauthorized(url) from e
                if e.code == 403:
                    raise Forbidden(url) from e
                last = e
                if e.code < 500:
                    raise HttpStatusError(url, e.code) from e
            except (OSError, http.client.IncompleteRead) as e:
                # Every transport failure: URLError for the connection phase
                # (DNS, refused, TLS, proxy), and for the read phase
                # TimeoutError, ConnectionResetError and IncompleteRead. All
                # are OSError except IncompleteRead (an HTTPException).
                # HTTPError is an OSError too but is handled above. Retried,
                # except a certificate that fails verification, which would
                # fail the same way again.
                last = e
                if _is_permanent_transport_error(e):
                    break
            if attempt < 2:
                time.sleep((2**attempt) * 0.5 + random.uniform(0, 0.3))
        # HTTPError subclasses URLError, so it is checked first: a 5xx that
        # outlasted the retries keeps its status rather than reading as a
        # network failure.
        if isinstance(last, urllib.error.HTTPError):
            raise HttpStatusError(url, last.code) from last
        if isinstance(last, (OSError, http.client.IncompleteRead)):
            raise Unreachable(url, _reason(last)) from last
        raise last


@dataclass(frozen=True)
class TerraformSettings:
    #: The host a customer's links carry (matching only). HCP Terraform is
    #: ``app.terraform.io``; Terraform Enterprise uses the customer's own host.
    host: str = "app.terraform.io"
    #: The JSON:API base for that host. HCP: https://app.terraform.io/api/v2.
    #: TFE: https://<host>/api/v2.
    api_base: str = "https://app.terraform.io/api/v2"
    token: str = ""
    timeout: float = 30.0
    include_workspace_settings: bool = True
    include_policy_checks: bool = True
    include_run_history: bool = True

    @property
    def host_lower(self) -> str:
        return self.host.lower()


class TerraformConnector:
    id = "terraform"

    def __init__(self, settings: TerraformSettings) -> None:
        self.s = settings
        self._http = TerraformSession(
            settings.api_base, settings.token, settings.timeout)

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> "TerraformConnector":
        if not cfg.get("token"):
            raise ConfigError(
                "connector 'terraform' needs token "
                "(as env:NAME or secretsmanager:ARN)"
            )
        extra = connector_settings("terraform", cfg, spec=TerraformSettings,
                                   consumed=("token", "api_base", "host"))
        host = str(cfg.get("host", TerraformSettings.host)).lower()
        default_base = f"https://{host}/api/v2"
        api_base = str(cfg.get("api_base", default_base)).rstrip("/")
        if not api_base.startswith("https://"):
            raise ConfigError(
                "connector 'terraform' api_base must be an https:// URL")
        # Links are matched on `host` and requests go to `api_base`; on HCP
        # Terraform and Terraform Enterprise both live on one host, so a
        # mismatch is a misconfiguration that would query the wrong host or
        # never match a link.
        if urllib.parse.urlsplit(api_base).netloc.lower() != host:
            raise ConfigError(
                f"connector 'terraform' api_base host must match host "
                f"({host!r}); set host to the Terraform host your links use")
        return cls(TerraformSettings(
            token=resolve_secret(str(cfg["token"])),
            host=host,
            api_base=api_base,
            **extra,
        ))

    # -- Connector protocol --------------------------------------------------

    def matches(self, url: str) -> bool:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return False
        if parts.netloc.lower() != self.s.host_lower:
            return False
        return self._target(parts.path) is not None

    def fetch(self, url: str) -> Iterable[Document]:
        parts = urllib.parse.urlsplit(url)
        target = self._target(parts.path)
        if target is None:
            yield self._skip(url[:64], SkipReason.UNSUPPORTED_LINK)
            return
        kind, org, workspace = target
        try:
            if kind == "workspace":
                documents = list(self._workspace_documents(org, workspace, url))
            else:
                documents = list(self._org_documents(org, url))
        except RateLimited as e:
            yield self._skip(
                f"{org}-{workspace or ''}", SkipReason.FETCH_FAILED,
                note="HCP Terraform rate limit hit — not retried; the next "
                "scheduled run tries again"
                + (f" (resets at {e.reset})" if e.reset else ""))
            return
        except Unauthorized:
            yield self._skip(
                f"{org}-{workspace or ''}", SkipReason.FETCH_FAILED,
                note="HCP Terraform rejected the token (401) — it is invalid, "
                "expired or revoked; replace the token the connector reads")
            return
        except Unreachable as e:
            yield self._skip(
                f"{org}-{workspace or ''}", SkipReason.FETCH_FAILED,
                note=f"could not reach {self.s.host} ({e.reason}) — check "
                "network, proxy and TLS settings, and for Terraform "
                "Enterprise the configured host; the next scheduled run "
                "tries again")
            return
        except HttpStatusError as e:
            where = urllib.parse.urlsplit(e.url).path
            yield self._skip(
                f"{org}-{workspace or ''}", SkipReason.FETCH_FAILED,
                note=(f"HCP Terraform answered HTTP {e.status} for {where} "
                      "after 3 attempts — a server-side error; nothing from "
                      "this link was uploaded and the next scheduled run "
                      "tries again" if e.transient else
                      f"HCP Terraform answered HTTP {e.status} for {where}"))
            return
        except ValueError:
            yield self._skip(
                f"{org}-{workspace or ''}", SkipReason.FETCH_FAILED,
                note=f"HCP Terraform returned a response for {org}/"
                f"{workspace or ''} that is not valid JSON")
            return
        except Exception as e:  # noqa: BLE001 — fetch must never raise
            # The Connector contract forbids raising. Anything reaching here
            # is a defect rather than an API answer, so it is named by type.
            yield self._skip(
                f"{org}-{workspace or ''}", SkipReason.FETCH_FAILED,
                note=f"could not read {org}/{workspace or ''} from HCP "
                f"Terraform — unexpected {type(e).__name__}")
            return
        yield from documents

    # -- link resolution -----------------------------------------------------

    def _target(self, path: str) -> Optional[tuple[str, str, Optional[str]]]:
        """Classify an app.terraform.io path into a workspace or org target.

        HCP Terraform UI paths:
          ``/app/{org}/workspaces/{name}``        -> workspace
          ``/app/{org}/workspaces``               -> org (the workspace list)
          ``/app/{org}``                          -> org

        Deeper workspace sub-pages (``/runs``, ``/settings`` …) resolve to the
        workspace they belong to. Anything else is not a target.
        """
        segs = [s for s in path.split("/") if s]
        if len(segs) < 2 or segs[0] != "app":
            return None
        org = segs[1]
        if not org or org in _RESERVED_APP_SEGMENTS:
            return None
        if len(segs) == 2:
            return ("org", org, None)
        if segs[2] != "workspaces":
            return None
        if len(segs) == 3:
            return ("org", org, None)
        workspace = segs[3]
        if not workspace:
            return None
        return ("workspace", org, workspace)

    # -- workspace evidence --------------------------------------------------

    def _workspace_documents(
        self, org: str, workspace: str, url: str
    ) -> Iterator[Document]:
        slug = f"{org}/{workspace}"
        try:
            ws = self._http.get_data(
                f"/organizations/{urllib.parse.quote(org)}/workspaces/"
                f"{urllib.parse.quote(workspace)}")
        except _DOCUMENT_ERRORS as e:
            if _is_transient(e):
                raise
            if isinstance(e, NotVisible):
                yield self._skip(
                    slug, SkipReason.NOT_FOUND_OR_NO_ACCESS,
                    note=f"workspace {slug} not found, or not visible to "
                    "this token — check the token's organization matches the "
                    "link and that it has read access to the workspace")
            else:
                yield self._document_error(slug, None, f"workspace {slug}", e)
            return

        if not isinstance(ws, dict):
            yield self._skip(
                slug, SkipReason.FETCH_FAILED,
                note=f"workspace {slug} returned an unexpected shape")
            return
        ws_id = ws.get("id")
        attrs = _dict(ws.get("attributes"))

        if self.s.include_workspace_settings:
            yield self._workspace_settings_document(slug, attrs, url)
        wants_runs = self.s.include_policy_checks or self.s.include_run_history
        if not wants_runs:
            return
        if not ws_id:
            yield self._skip(
                f"{slug}-runs", SkipReason.FETCH_FAILED,
                self._prov(slug, source_url=url, evidence="runs"),
                note=f"workspace {slug} was returned without an id, so its "
                "policy results and run history could not be read")
            return

        ws_id = str(ws_id)
        # One read serves both documents. created_by, plan and
        # configuration_version are verified include names on the runs
        # endpoint. The include parameter takes underscores (created_by) while
        # the relationship keys are hyphenated (created-by); both are HCP's
        # names, verified live — do not "align" them.
        try:
            runs, included = self._http.get_collection_included(
                f"/workspaces/{urllib.parse.quote(ws_id)}/runs"
                f"?page%5Bsize%5D={RUN_HISTORY_LIMIT}"
                "&include=created_by,plan,configuration_version",
                limit=RUN_HISTORY_LIMIT)
        except _DOCUMENT_ERRORS as e:
            if _is_transient(e):
                raise
            for evidence, stem in (("policy_check", "policy-check"),
                                   ("run_history", "run-history")):
                if not self._wants(evidence):
                    continue
                base = self._prov(slug, source_url=url, evidence=evidence,
                                  workspace_id=ws_id)
                yield self._document_error(
                    f"{slug}-{stem}", base, f"runs on {slug}", e)
            return

        runs = _newest_first(runs)
        if self.s.include_policy_checks:
            yield self._policy_check_document(slug, ws_id, runs, url)
        if self.s.include_run_history:
            yield self._run_history_document(slug, ws_id, runs, included, url)

    def _wants(self, evidence: str) -> bool:
        return {"policy_check": self.s.include_policy_checks,
                "run_history": self.s.include_run_history}[evidence]

    def _workspace_settings_document(
        self, slug: str, attrs: Mapping[str, Any], url: str
    ) -> Document:
        base = self._prov(slug, source_url=url, evidence="workspace_settings")
        body = _workspace_settings_html(slug, attrs)
        return self._html_document(
            f"{slug}-workspace-settings", body, base,
            key=self._key(slug, "workspace_settings"))

    def _policy_check_document(
        self, slug: str, ws_id: str, runs: list, url: str
    ) -> Document:
        """Policy results of the newest run that reached the policy stage.

        HCP evaluates policies only after a successful plan, so the latest run
        is often not one that reached the policy stage (it errored, is still
        queued, or was discarded first). The runs are scanned newest first,
        and the first one with a recorded result is shown, from both sources.
        A newer run that went on to apply with no result from either source
        is shown instead: it passed the policy stage with no policy set
        enforced. If no run qualifies, the document says so and names the
        latest run's status, rather than claiming that no checks ran.
        """
        stem = f"{slug}-policy-check"
        base = self._prov(slug, source_url=url, evidence="policy_check",
                          workspace_id=ws_id)
        if not runs:
            return self._skip(
                stem, SkipReason.NO_CONTENT, base,
                note=f"{slug} has no runs yet — no policy result to read")
        fetched = 0
        for run in runs:
            # A run without an id cannot be asked about; a malformed entry is
            # passed over rather than failing the link.
            if not run.get("id") or not _completed_plan(run):
                continue
            known = _has_policy_results(run)
            # A run with no recorded result proves no policy set was enforced
            # only if it went on to apply: the policy stage sits between plan
            # and apply. A no-change or discarded run without results is
            # inconclusive, so an older run is looked at instead.
            if known is False and not _went_to_apply(run):
                continue
            if fetched >= POLICY_RUN_FETCH_LIMIT:
                break
            fetched += 1
            run_id = str(run.get("id") or "")
            try:
                checks = self._policy_checks(run)
                evaluations = self._policy_evaluations(run)
            except _DOCUMENT_ERRORS as e:
                if _is_transient(e):
                    raise
                return self._document_error(
                    stem, base, f"policy results of run {run_id} on {slug}", e)
            if not checks and not evaluations and not _went_to_apply(run):
                continue
            base = {**base, "run_id": run_id, "policy_checks": len(checks),
                    "policy_evaluations": len(evaluations)}
            body = _policy_check_html(slug, run, checks, evaluations,
                                      latest=runs[0])
            return self._html_document(
                stem, body, base, key=self._key(slug, "policy_check"))
        base = {**base, "run_id": runs[0].get("id"), "runs_read": len(runs)}
        body = _no_policy_result_html(slug, runs)
        return self._html_document(
            stem, body, base, key=self._key(slug, "policy_check"))

    def _policy_checks(self, run: Mapping[str, Any]) -> list:
        """Legacy Sentinel policy checks of ``run``.

        The run's ``policy-checks`` relationship lists their ids, so a run
        that has none costs no request. If the relationship is absent (an
        older Terraform Enterprise), the endpoint is asked directly.
        """
        rel = _rel_ids(run, "policy-checks")
        if rel is not None and not rel:
            return []
        return self._http.get_collection(
            f"/runs/{urllib.parse.quote(str(run['id']))}/policy-checks",
            limit=50)

    def _policy_evaluations(self, run: Mapping[str, Any]) -> list:
        """Policy evaluations (OPA, agent-based Sentinel) of ``run``.

        They hang off the run's task stages. The stage ids come from the
        run's ``task-stages`` relationship when present, so a run without
        stages costs no request.
        """
        stage_ids = _rel_ids(run, "task-stages")
        if stage_ids is None:
            stages = self._http.get_collection(
                f"/runs/{urllib.parse.quote(str(run['id']))}/task-stages",
                limit=TASK_STAGE_LIMIT)
            stage_ids = [str(s["id"]) for s in stages
                         if isinstance(s, dict) and s.get("id")]
        evaluations: list = []
        for stage_id in sorted(stage_ids)[:TASK_STAGE_LIMIT]:
            evaluations.extend(self._http.get_collection(
                f"/task-stages/{urllib.parse.quote(stage_id)}"
                "/policy-evaluations", limit=50))
        return evaluations

    def _run_history_document(
        self, slug: str, ws_id: str, runs: list,
        included: Mapping[tuple[str, str], Mapping[str, Any]], url: str,
    ) -> Document:
        stem = f"{slug}-run-history"
        base = self._prov(slug, source_url=url, evidence="run_history",
                          workspace_id=ws_id)
        if not runs:
            return self._skip(stem, SkipReason.NO_CONTENT, base,
                              note=f"{slug} has no runs yet")
        base = {**base, "runs": len(runs)}
        # A transient failure in here propagates and fails the whole link
        # (see _confirmers), so no document of this link uploads and the
        # bridge retries it.
        confirmers = self._confirmers(runs)
        body = _run_history_html(slug, runs, included, confirmers)
        return self._html_document(
            stem, body, base, key=self._key(slug, "run_history"))

    def _confirmers(self, runs: list) -> dict[str, str]:
        """Who confirmed each manually confirmed run, keyed by run id.

        Read from the run's ``confirmed`` run-event actor. Only asked for
        applied runs that were confirmed and not auto-applied (an auto-applied
        run has no confirming actor: verified live, the actor is null), and
        for at most ``CONFIRMER_LOOKUP_LIMIT`` of them, since each costs one
        request.

        A stable failure (403/404, another 4xx, a page that is malformed,
        oversized or not JSON) recurs on every poll, so that run's confirmer
        is left unknown ("—"). A transient failure (rate limit, unreachable
        host, a 5xx that outlasted the retries) and a rejected token are
        raised: the confirmer is part of the body, and the body's digest is
        the evidence version, so rendering "—" for a passing failure would
        mint a new evidence version from unchanged state. Raising fails the
        whole link, so nothing uploads and the bridge retries it.
        """
        out: dict[str, str] = {}
        looked_up = 0
        for r in runs:
            if looked_up >= CONFIRMER_LOOKUP_LIMIT:
                break
            if not isinstance(r, dict) or not r.get("id"):
                continue
            if _approval(_dict(r.get("attributes"))) != "manually confirmed":
                continue
            looked_up += 1
            try:
                events, included = self._http.get_collection_included(
                    f"/runs/{urllib.parse.quote(str(r['id']))}/run-events"
                    "?include=actor", limit=100)
            except _DOCUMENT_ERRORS as e:
                if _is_transient(e):
                    raise
                continue
            for e in events:
                if not isinstance(e, dict):
                    continue
                if (_dict(e.get("attributes"))).get("action") != "confirmed":
                    continue
                user = _included_attrs(e, "actor", included)
                if user.get("username"):
                    out[str(r["id"])] = str(user["username"])
                break
        return out

    def _document_error(
        self, stem: str, provenance: Optional[Mapping[str, Any]], what: str,
        e: BaseException,
    ) -> Document:
        """The skip for a document whose read failed with a stable error."""
        if isinstance(e, NotVisible):
            return self._skip(
                stem, SkipReason.NOT_FOUND_OR_NO_ACCESS, provenance,
                note=f"{what} not readable with this token (HTTP "
                f"{403 if isinstance(e, Forbidden) else 404}) — reported as "
                "unread, not as absent")
        if isinstance(e, ResponseTooLarge):
            return self._skip(stem, SkipReason.TOO_LARGE, provenance)
        if isinstance(e, HttpStatusError):
            return self._skip(
                stem, SkipReason.FETCH_FAILED, provenance,
                note=f"{what}: HCP Terraform answered HTTP {e.status}")
        return self._skip(
            stem, SkipReason.FETCH_FAILED, provenance,
            note=f"{what}: the response was malformed or not JSON — "
            "reported as unread, not as absent")

    # -- organisation evidence -----------------------------------------------

    def _org_documents(self, org: str, url: str) -> Iterator[Document]:
        base = self._prov(org, source_url=url, evidence="policy_sets")
        try:
            policy_sets = self._http.get_collection(
                f"/organizations/{urllib.parse.quote(org)}/policy-sets",
                limit=100)
        except NotVisible:
            yield self._skip(
                f"{org}-policy-sets", SkipReason.NOT_FOUND_OR_NO_ACCESS, base,
                note=f"organization {org} not found, or its policy sets are "
                "not visible to this token — an organization token can read "
                "them")
            return
        except ResponseTooLarge:
            yield self._skip(f"{org}-policy-sets", SkipReason.TOO_LARGE, base)
            return
        except MalformedResponse:
            yield self._skip(
                f"{org}-policy-sets", SkipReason.FETCH_FAILED, base,
                note=f"policy sets on {org} answered with a malformed response")
            return
        base = {**base, "policy_sets": len(policy_sets)}
        body = _policy_sets_html(org, policy_sets)
        yield self._html_document(f"{org}-policy-sets", body, base,
                                  key=self._key(org, "policy_sets"))

    # -- helpers -------------------------------------------------------------

    def _prov(self, owner: str, **extra: Any) -> dict:
        prov = {
            "connector": self.id,
            "host": self.s.host,
            "api_base": self.s.api_base,
            "owner": owner,
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
        }
        prov.update(extra)
        return prov

    def _key(self, owner: str, evidence: str) -> str:
        """The document's identity: ``org/workspace`` (or ``org``) and the
        evidence kind. Never a run id or digest, which are versions."""
        return f"terraform:{self.s.host_lower}:{owner}:{evidence}"

    def _html_document(
        self, stem: str, body: str, provenance: Mapping[str, Any], *, key: str
    ) -> Document:
        # The digest of the composed body is the version (the marker): the
        # title stays the same across versions, and the bridge uploads a new
        # version of the item only when the digest changes. The policy-check
        # run id is not the version: a newer run with the same results is
        # the same evidence.
        stamp = hashlib.sha256(body.encode()).hexdigest()[:12]
        name = stable_title(stem, "html", key)
        content = body.encode()
        prov = {**provenance, "content_digest": stamp}
        if len(content) > MAX_EVIDENCE_BYTES:
            return Document(name=name, mime="text/html", provenance=prov,
                            skip=SkipReason.TOO_LARGE)
        return Document(name=name, mime="text/html", content=content,
                        provenance=prov, key=key, marker=stamp,
                        legacy_name=_legacy_title(stem, stamp))

    def _skip(
        self, stem: str, reason: SkipReason,
        provenance: Optional[Mapping[str, Any]] = None,
        note: Optional[str] = None,
    ) -> Document:
        return Document(
            name=sanitize_title(stem, "html"),
            mime="text/html",
            provenance=dict(provenance or {"connector": self.id}),
            skip=reason,
            note=note,
        )


def _legacy_title(stem: str, stamp: str) -> str:
    """The title under the earlier version-in-title scheme.

    Kept only to fill ``Document.legacy_name``, so the bridge can move the
    control links of the item a document had under that scheme. Must keep
    producing exactly the old bytes; do not use it for new titles. 180
    bounded the stem BEFORE the digest so a long org/workspace name could not
    truncate the digest off (see sanitize_title's contract).
    """
    return sanitize_title(f"{stem[:180]}-{stamp}", "html")


# -- deterministic HTML composition (no timestamps; sorted; stable bytes) ----


def _esc(v: Any) -> str:
    return html.escape(str(v)) if v not in (None, "") else "—"


def _bool_row(label: str, value: Any) -> tuple[str, str]:
    if value is None:
        return (label, "—")
    return (label, "yes" if value else "no")


def _workspace_settings_html(slug: str, attrs: Mapping[str, Any]) -> str:
    rows = [
        ("Execution mode", _esc(attrs.get("execution-mode"))),
        _bool_row("Auto-apply", attrs.get("auto-apply")),
        ("Terraform version", _esc(attrs.get("terraform-version"))),
        _bool_row("VCS-driven", bool(attrs.get("vcs-repo"))),
        ("Working directory", _esc(attrs.get("working-directory"))),
        _bool_row("Structured run output", attrs.get("structured-run-output-enabled")),
        _bool_row("Assessments (drift) enabled",
                  attrs.get("assessments-enabled")),
        _bool_row("File triggers enabled", attrs.get("file-triggers-enabled")),
    ]
    # Deliberately not shown: locked (true only while a run holds the lock),
    # resource-count and latest-change-at. They describe the workspace at one
    # moment rather than how it is governed, and would mint a new evidence
    # version on every apply.
    table = "".join(
        f"<tr><th>{html.escape(k)}</th><td>{v}</td></tr>" for k, v in rows)
    return (
        f"<h1>Workspace settings: {html.escape(slug)}</h1>"
        f"<table>{table}</table>"
    )


def _run_label(run: Mapping[str, Any]) -> str:
    a = _dict(run.get("attributes")) if isinstance(run, dict) else {}
    return f"{_esc(run.get('id'))} ({_esc(a.get('status'))})"


def _policy_check_html(
    slug: str, run: Mapping[str, Any], checks: list, evaluations: list,
    latest: Optional[Mapping[str, Any]] = None,
) -> str:
    # List endpoints do not promise an order; the body digest is the evidence
    # version, so rows are sorted by id to keep unchanged state stable.
    def by_id(items: list) -> list:
        return sorted((i for i in items if isinstance(i, dict)),
                      key=lambda i: str(i.get("id") or ""))

    rows = []
    for c in by_id(checks):
        a = _dict(c.get("attributes"))
        r = _dict(a.get("result"))
        rows.append(
            "<tr><td>Sentinel policy check</td><td>sentinel</td>"
            f"<td>{_esc(a.get('status'))}</td>"
            f"<td>{_esc(a.get('scope'))}</td>"
            f"<td>{_esc(r.get('passed'))}</td>"
            f"<td>{_esc(r.get('hard-failed'))}</td>"
            f"<td>{_esc(r.get('soft-failed'))}</td>"
            f"<td>{_esc(r.get('advisory-failed'))}</td>"
            "<td>—</td></tr>"
        )
    for e in by_id(evaluations):
        a = _dict(e.get("attributes"))
        r = _dict(a.get("result-count"))
        rows.append(
            "<tr><td>Policy evaluation</td>"
            f"<td>{_esc(a.get('policy-kind'))}</td>"
            f"<td>{_esc(a.get('status'))}</td>"
            "<td>—</td>"
            f"<td>{_esc(r.get('passed'))}</td>"
            f"<td>{_esc(r.get('mandatory-failed'))}</td>"
            "<td>—</td>"
            f"<td>{_esc(r.get('advisory-failed'))}</td>"
            f"<td>{_esc(r.get('errored'))}</td></tr>"
        )
    which = ("the most recent run with a recorded policy result" if rows
             else "the most recent run that went on to apply")
    ran = f"<p>Policy results of run {_run_label(run)}, {which}."
    if latest is not None and latest.get("id") != run.get("id"):
        ran += f" The latest run is {_run_label(latest)}."
    ran += "</p>"
    if rows:
        table = (
            "<table><tr><th>Source</th><th>Kind</th><th>Status</th>"
            "<th>Scope</th><th>Passed</th><th>Mandatory / hard failed</th>"
            "<th>Soft failed</th><th>Advisory failed</th><th>Errored</th></tr>"
            + "".join(rows) + "</table>"
        )
    else:
        table = (
            "<p>This run went on to apply, and neither a Sentinel policy "
            "check nor a policy evaluation (OPA or Sentinel) was recorded for "
            "it: no policy set was enforced on it. The policy stage runs "
            "between a successful plan and the apply, so no policy set "
            "applied to this workspace when the run was made.</p>"
        )
    return (
        f"<h1>Policy results: {html.escape(slug)}</h1>"
        f"{ran}"
        f"<p>Sentinel policy checks: {len(by_id(checks))} &middot; "
        f"policy evaluations: {len(by_id(evaluations))}</p>"
        f"{table}"
    )


def _no_policy_result_html(slug: str, runs: list) -> str:
    """No run in ``runs`` shows whether a policy set applies."""
    return (
        f"<h1>Policy results: {html.escape(slug)}</h1>"
        f"<p>None of the {len(runs)} most recent runs recorded a policy "
        "result or went on to apply, so none shows whether policy sets apply "
        "to this workspace: a run that errors, is discarded, is still queued "
        "or has no changes to apply may not reach the policy stage. The "
        f"latest run is {_run_label(runs[0])}.</p>"
    )


def _has_policy_results(run: Mapping[str, Any]) -> Optional[bool]:
    """Whether the run's relationships list policy checks or task stages.

    None when a relationship is absent, so the endpoints must be asked.
    Task stages also carry run tasks, so True means "worth reading", not
    "has a policy evaluation".
    """
    checks = _rel_ids(run, "policy-checks")
    stages = _rel_ids(run, "task-stages")
    if checks or stages:
        return True
    if checks is None or stages is None:
        return None
    return False


def _went_to_apply(run: Mapping[str, Any]) -> bool:
    """Whether the run passed its policy stage and started applying."""
    a = _dict(run.get("attributes"))
    ts = _dict(a.get("status-timestamps"))
    return a.get("status") == "applied" or bool(ts.get("applying-at"))


def _completed_plan(run: Mapping[str, Any]) -> bool:
    """Whether ``run`` finished a successful plan and left its policy stage.

    A ``planned-at`` timestamp marks a successful plan (verified live: errored
    plans carry none). A run with a recorded policy result counts too, in case
    a host omits the timestamp. A run still inside its policy stage is passed
    over, so a link posted mid-run does not record a half-finished check.
    """
    if not isinstance(run, dict):
        return False
    a = _dict(run.get("attributes"))
    if a.get("status") in _POLICY_PENDING_STATUSES:
        return False
    if _dict(a.get("status-timestamps")).get("planned-at"):
        return True
    return bool(_rel_ids(run, "policy-checks") or _rel_ids(run, "task-stages"))


def _rel_ids(resource: Mapping[str, Any], name: str) -> Optional[list[str]]:
    """Ids of a to-many JSON:API relationship, or None if it is absent."""
    rel = _dict(resource.get("relationships")).get(name)
    if not isinstance(rel, dict) or not isinstance(rel.get("data"), list):
        return None
    return [str(d["id"]) for d in rel["data"]
            if isinstance(d, dict) and d.get("id")]


def _dict(value: Any) -> Mapping[str, Any]:
    """``value`` when it is a mapping, else an empty one.

    API fields that should be objects are read through this, so a malformed
    shape renders as unknown ("—") instead of failing the whole link.
    """
    return value if isinstance(value, dict) else {}


def _newest_first(runs: list) -> list:
    """Runs sorted newest first by ``created-at``, then id, for stable bytes.

    List endpoints do not promise an order, and the body digest is the
    evidence version, so the order is fixed here rather than taken from the
    response.
    """
    valid = [r for r in runs if isinstance(r, dict)]
    return sorted(
        valid,
        key=lambda r: (str(_dict(r.get("attributes")).get("created-at") or ""),
                       str(r.get("id") or "")),
        reverse=True,
    )


def _rel_id(resource: Mapping[str, Any], name: str) -> Optional[tuple[str, str]]:
    """``(type, id)`` of a to-one JSON:API relationship, or None."""
    rel = _dict(_dict(resource.get("relationships")).get(name))
    data = rel.get("data") if isinstance(rel, dict) else None
    if isinstance(data, dict) and data.get("type") and data.get("id"):
        return (str(data["type"]), str(data["id"]))
    return None


def _included_attrs(
    resource: Mapping[str, Any], name: str,
    included: Mapping[tuple[str, str], Mapping[str, Any]],
) -> Mapping[str, Any]:
    key = _rel_id(resource, name)
    inc = included.get(key) if key else None
    return (_dict(inc.get("attributes"))) if isinstance(inc, dict) else {}


#: Final run statuses other than applied, with how each is shown.
_ENDED_WITHOUT_APPLY = {
    "planned_and_finished": "no changes to apply",
    "discarded": "discarded (not applied)",
    "errored": "errored (not applied)",
    "canceled": "canceled (not applied)",
    "force_canceled": "canceled (not applied)",
    "policy_soft_failed": "stopped by a soft-mandatory policy (not applied)",
}


def _approval(attrs: Mapping[str, Any]) -> str:
    """How the run ended, and for an applied run how it was authorised.

    Decided from the status first, so only a run that actually applied is
    described as auto-applied or confirmed:

    - applied: "auto-applied (no confirmation gate)" when the run's own
      ``auto-apply`` is set (which includes ``terraform apply
      -auto-approve``, whatever the workspace setting), otherwise "manually
      confirmed". Who confirmed is resolved separately from the run-events
      actor (``_confirmers``).
    - a plan-only run: "plan only (no apply)".
    - planned_and_finished: "no changes to apply".
    - discarded, errored, canceled, policy_soft_failed: said so, "not applied";
      an errored run that had started applying may be partly applied.
    - anything else: "in progress (<status>)".
    """
    status = str(attrs.get("status") or "")
    if status == "applied":
        if attrs.get("auto-apply"):
            return "auto-applied (no confirmation gate)"
        return "manually confirmed"
    if attrs.get("plan-only"):
        return "plan only (no apply)"
    if status == "errored" and _dict(attrs.get("status-timestamps")).get(
            "applying-at"):
        # The apply started and failed: some changes may have been made.
        return "errored during apply (may be partly applied)"
    if status in _ENDED_WITHOUT_APPLY:
        return _ENDED_WITHOUT_APPLY[status]
    return f"in progress ({status or 'unknown status'})"


def _run_history_html(
    slug: str, runs: list,
    included: Optional[Mapping[tuple[str, str], Mapping[str, Any]]] = None,
    confirmers: Optional[Mapping[str, str]] = None,
) -> str:
    included = included or {}
    confirmers = confirmers or {}
    valid_runs = _newest_first(runs)
    rows = []
    for r in valid_runs:
        a = _dict(r.get("attributes"))
        ts = _dict(a.get("status-timestamps"))
        user = _included_attrs(r, "created-by", included)
        plan = _included_attrs(r, "plan", included)
        cv = _included_attrs(r, "configuration-version", included)
        # HCP reports the counts as null until the plan has produced them.
        changes = (
            f"+{plan.get('resource-additions') or 0} "
            f"~{plan.get('resource-changes') or 0} "
            f"-{plan.get('resource-destructions') or 0}"
            if plan else "—"
        )
        rows.append(
            "<tr>"
            f"<td>{_esc(r.get('id'))}</td>"
            f"<td>{_esc(a.get('status'))}</td>"
            f"<td>{_esc(user.get('username'))}</td>"
            f"<td>{_esc(a.get('trigger-reason'))}</td>"
            f"<td>{_esc(cv.get('source') or a.get('source'))}</td>"
            f"<td>{html.escape(_approval(a))}</td>"
            f"<td>{_esc(confirmers.get(str(r.get('id'))))}</td>"
            f"<td>{_esc(ts.get('confirmed-at'))}</td>"
            f"<td>{_esc(ts.get('applied-at'))}</td>"
            f"<td>{_esc(changes)}</td>"
            f"<td>{_esc(a.get('message'))}</td>"
            "</tr>"
        )
    table = (
        "<table><tr><th>Run</th><th>Status</th><th>Queued by</th>"
        "<th>Trigger</th><th>Configuration source</th><th>Outcome</th>"
        "<th>Confirmed by</th><th>Confirmed at</th><th>Applied at</th>"
        "<th>Plan changes (+add ~change -destroy)</th><th>Message</th></tr>"
        + "".join(rows) + "</table>"
        if rows else "<p>No runs recorded for this workspace.</p>"
    )
    return (
        f"<h1>Run history: {html.escape(slug)}</h1>"
        f"<p>The {len(valid_runs)} most recent runs, with who queued each, "
        f"how it ended and how an applied run was authorised, and what its "
        f"plan changed.</p>"
        f"{table}"
    )


def _policy_sets_html(org: str, policy_sets: list) -> str:
    valid = [p for p in policy_sets if isinstance(p, dict)]
    rows = sorted(
        (
            (
                str((_dict(p.get("attributes"))).get("name") or ""),
                str((_dict(p.get("attributes"))).get("kind") or ""),
                bool((_dict(p.get("attributes"))).get("global")),
                (_dict(p.get("attributes"))).get("policy-count"),
            )
            for p in valid
        ),
        # policy-count may be absent (None); never compare it, or a set with a
        # count next to one without raises TypeError.
        key=lambda r: (r[0], r[1], r[2], str(r[3])),
    )
    body_rows = "".join(
        f"<tr><td>{_esc(name)}</td><td>{_esc(kind)}</td>"
        f"<td>{'yes' if is_global else 'no'}</td><td>{_esc(count)}</td></tr>"
        for name, kind, is_global, count in rows
    )
    table = (
        "<table><tr><th>Policy set</th><th>Kind</th><th>Global</th>"
        "<th>Policies</th></tr>" + body_rows + "</table>"
        if rows else "<p>No policy sets configured in this organization.</p>"
    )
    return (
        f"<h1>Policy sets: {html.escape(org)}</h1>"
        f"<p>{len(valid)} policy set(s) configured.</p>"
        f"{table}"
    )
