"""Terraform connector tests. Offline fixtures mirror real HCP JSON:API shapes."""

import urllib.request

import pytest

from assurance.config import ConfigError
from assurance.connectors.terraform import (
    CONFIRMER_LOOKUP_LIMIT,
    HttpStatusError,
    POLICY_RUN_FETCH_LIMIT,
    Forbidden,
    MalformedResponse,
    NotFound,
    NotVisible,
    RateLimited,
    ResponseTooLarge,
    TerraformConnector,
    TerraformSession,
    TerraformSettings,
    Unauthorized,
    Unreachable,
    _StripAuthOnCrossHostRedirect,
)
from assurance.connectors.terraform import _legacy_title
from assurance.core import SkipReason, stable_title

HOST = "app.terraform.io"


def _connector(**overrides) -> TerraformConnector:
    return TerraformConnector(TerraformSettings(token="tok", **overrides))


# -- fixtures: shapes trimmed from real HCP Terraform JSON:API responses -----

WORKSPACE = {
    "id": "ws-abc123",
    "type": "workspaces",
    "attributes": {
        "name": "ws-controlled",
        "execution-mode": "remote",
        "auto-apply": False,
        "terraform-version": "1.9.5",
        "vcs-repo": None,
        "assessments-enabled": True,
        "locked": False,
        "resource-count": 3,
    },
}
RUN = {
    "id": "run-xyz789",
    "type": "runs",
    "attributes": {
        "status": "applied",
        "source": "tfe-api",
        "message": "do-nothing apply",
        "created-at": "2026-10-12T10:00:00Z",
        "actions": {"is-confirmable": False},
        "status-timestamps": {
            "planned-at": "2026-10-12T10:00:30+00:00",
            "applying-at": "2026-10-12T10:01:00+00:00",
        },
    },
    "relationships": {
        "policy-checks": {"data": [{"id": "polchk-1", "type": "policy-checks"}]},
        "task-stages": {"data": []},
    },
}
POLICY_CHECK = {
    "id": "polchk-1",
    "type": "policy-checks",
    "attributes": {
        "status": "passed",
        "scope": "organization",
        "result": {
            "passed": 1, "total-failed": 1, "hard-failed": 0,
            "soft-failed": 0, "advisory-failed": 1,
        },
    },
}
POLICY_SETS = [
    {"id": "polset-1", "type": "policy-sets",
     "attributes": {"name": "assurance-baseline", "kind": "sentinel",
                    "global": False, "policy-count": 2}},
]


def _policy_run(rid, created, status, checks=(), stages=(), applied=None,
                planned=True):
    """A run shaped like the live list response, with policy relationships."""
    applied = status == "applied" if applied is None else applied
    ts = {}
    if planned:
        ts["planned-at"] = created
    if applied:
        ts["applying-at"] = created
    return {
        "id": rid, "type": "runs",
        "attributes": {"status": status, "created-at": created,
                       "status-timestamps": ts},
        "relationships": {
            "policy-checks": {"data": [{"id": i, "type": "policy-checks"}
                                       for i in checks]},
            "task-stages": {"data": [{"id": i, "type": "task-stages"}
                                     for i in stages]},
        },
    }


class FakeSession:
    """Serves canned JSON:API data keyed by a substring of the request path.

    ``seen`` records query-stripped paths so a test can assert positively which
    calls were made. ``get_data`` returns a single resource; ``get_collection``
    returns a list, honouring the ``limit`` argument.
    """

    def __init__(self, data=None, collections=None, fail=None, included=None):
        self.data = data or {}
        self.collections = collections or {}
        self.fail = fail or {}
        self.included = included or []
        self.seen = []
        self.queries = []

    def _check_fail(self, path):
        self.queries.append(path)
        bare = path.split("?", 1)[0]
        self.seen.append(bare)
        for key, exc in self.fail.items():
            if key in bare:
                raise exc
        return bare

    def get_data(self, path):
        bare = self._check_fail(path)
        for key, value in self.data.items():
            if key in bare:
                return value
        raise NotFound(path)

    def get_collection(self, path, limit):
        bare = self._check_fail(path)
        for key, value in self.collections.items():
            if key in bare:
                return value[:limit]
        return []

    def get_collection_included(self, path, limit):
        items = self.get_collection(path, limit)  # records the query
        return items, {(i["type"], i["id"]): i for i in self.included}


def _attach(connector, session):
    connector._http = session
    return connector


# -- configuration -----------------------------------------------------------


def test_from_config_requires_token():
    with pytest.raises(ConfigError):
        TerraformConnector.from_config({})


def test_from_config_rejects_literal_token():
    # resolve_secret refuses a literal; only env:/secretsmanager: references
    with pytest.raises(ConfigError):
        TerraformConnector.from_config({"token": "my-raw-token"})


def test_from_config_rejects_unknown_setting(monkeypatch):
    monkeypatch.setenv("TFC_TOKEN", "x")
    with pytest.raises(ConfigError):
        TerraformConnector.from_config(
            {"token": "env:TFC_TOKEN", "bogus": True})


def test_from_config_rejects_non_https_api_base(monkeypatch):
    monkeypatch.setenv("TFC_TOKEN", "x")
    with pytest.raises(ConfigError):
        TerraformConnector.from_config(
            {"token": "env:TFC_TOKEN", "api_base": "http://app.terraform.io/api/v2"})


def test_from_config_rejects_api_base_on_another_host(monkeypatch):
    # Links are matched on host while requests go to api_base; letting them
    # differ would query the wrong host or never match a link at all.
    monkeypatch.setenv("TFC_TOKEN", "t")
    with pytest.raises(ConfigError, match="host"):
        TerraformConnector.from_config(
            {"token": "env:TFC_TOKEN", "api_base": "https://tfe.example.com/api/v2"})


def test_from_config_accepts_matching_host_and_api_base(monkeypatch):
    monkeypatch.setenv("TFC_TOKEN", "t")
    c = TerraformConnector.from_config(
        {"token": "env:TFC_TOKEN", "host": "TFE.example.com",
         "api_base": "https://tfe.example.com/api/v2"})
    assert c.s.api_base == "https://tfe.example.com/api/v2"


def test_from_config_default_api_base_follows_host(monkeypatch):
    monkeypatch.setenv("TFC_TOKEN", "x")
    c = TerraformConnector.from_config(
        {"token": "env:TFC_TOKEN", "host": "tfe.example.com"})
    assert c.s.api_base == "https://tfe.example.com/api/v2"


# -- matches ------------------------------------------------------------------


@pytest.mark.parametrize("url,ok", [
    ("https://app.terraform.io/app/my-org/workspaces/ws-controlled", True),
    ("https://app.terraform.io/app/my-org/workspaces", True),
    ("https://app.terraform.io/app/my-org", True),
    ("https://app.terraform.io/app/my-org/workspaces/ws/runs", True),
    ("https://github.com/org/repo", False),
    ("https://app.terraform.io/", False),
    ("ftp://app.terraform.io/app/org", False),
    ("https://app.terraform.io/settings", False),
])
def test_matches(url, ok):
    assert _connector().matches(url) is ok


def test_matches_respects_configured_host():
    c = _connector(host="tfe.example.com")
    assert c.matches("https://tfe.example.com/app/org/workspaces/w") is True
    assert c.matches("https://app.terraform.io/app/org/workspaces/w") is False


# -- target classification ---------------------------------------------------


def test_target_workspace_subpage_resolves_to_workspace():
    kind, org, ws = _connector()._target("/app/acme/workspaces/prod/runs")
    assert (kind, org, ws) == ("workspace", "acme", "prod")


def test_target_workspace_list_is_org():
    assert _connector()._target("/app/acme/workspaces") == ("org", "acme", None)


# -- workspace evidence -------------------------------------------------------


def test_workspace_yields_three_documents():
    c = _attach(_connector(), FakeSession(
        data={"/workspaces/ws-controlled": WORKSPACE},
        collections={
            "/workspaces/ws-abc123/runs": [RUN],
            "/runs/run-xyz789/policy-checks": [POLICY_CHECK],
        },
    ))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    accepted = [d for d in docs if d.accepted]
    kinds = {d.provenance.get("evidence") for d in accepted}
    assert kinds == {"workspace_settings", "policy_check", "run_history"}
    assert len(accepted) == 3


def test_workspace_settings_render_execution_mode():
    c = _attach(_connector(include_policy_checks=False,
                           include_run_history=False),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE}))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    body = docs[0].content.decode()
    assert "Workspace settings" in body
    assert "remote" in body            # execution mode
    assert "1.9.5" in body             # terraform version


def test_workspace_not_found_is_a_visible_skip():
    c = _attach(_connector(), FakeSession(fail={"/workspaces/": NotFound("x")}))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/missing"))
    assert len(docs) == 1
    assert docs[0].skip is SkipReason.NOT_FOUND_OR_NO_ACCESS


def test_forbidden_workspace_is_not_found_or_no_access():
    c = _attach(_connector(), FakeSession(fail={"/workspaces/": Forbidden("x")}))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/secret"))
    assert docs[0].skip is SkipReason.NOT_FOUND_OR_NO_ACCESS


def test_policy_check_with_no_runs_is_no_content_skip():
    c = _attach(_connector(include_workspace_settings=False,
                           include_run_history=False),
                FakeSession(
                    data={"/workspaces/ws-controlled": WORKSPACE},
                    collections={},  # no runs
                ))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    assert docs[0].skip is SkipReason.NO_CONTENT


# -- organisation evidence ----------------------------------------------------


def test_org_yields_policy_sets_document():
    c = _attach(_connector(), FakeSession(
        collections={"/organizations/acme/policy-sets": POLICY_SETS}))
    docs = list(c.fetch("https://app.terraform.io/app/acme"))
    assert len(docs) == 1
    assert docs[0].accepted
    assert docs[0].provenance.get("evidence") == "policy_sets"
    assert "assurance-baseline" in docs[0].content.decode()


def test_org_policy_sets_forbidden_is_visible_skip():
    c = _attach(_connector(), FakeSession(
        fail={"/policy-sets": Forbidden("x")}))
    docs = list(c.fetch("https://app.terraform.io/app/acme"))
    assert docs[0].skip is SkipReason.NOT_FOUND_OR_NO_ACCESS


# -- resilience: fetch must never raise --------------------------------------


def test_rate_limited_is_a_skip_not_a_raise():
    c = _attach(_connector(), FakeSession(
        fail={"/workspaces/": RateLimited("x", reset="60")}))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/w"))
    assert docs[0].skip is SkipReason.FETCH_FAILED
    assert "rate limit" in (docs[0].note or "")


def test_unexpected_error_is_a_skip_not_a_raise():
    c = _attach(_connector(), FakeSession(
        fail={"/workspaces/": RuntimeError("boom")}))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/w"))
    assert docs[0].skip is SkipReason.FETCH_FAILED


def test_unsupported_link_is_skipped():
    c = _connector()
    docs = list(c.fetch("https://app.terraform.io/settings"))
    assert docs[0].skip is SkipReason.UNSUPPORTED_LINK


# -- evidence identity: digest is the version --------------------------------


def _settings_doc(ws=WORKSPACE, org="acme", name="ws-controlled"):
    c = _attach(_connector(include_policy_checks=False,
                           include_run_history=False),
                FakeSession(data={f"/workspaces/{name}": ws}))
    return list(c.fetch(
        f"https://app.terraform.io/app/{org}/workspaces/{name}"))[0]


def test_same_config_same_title_is_stable():
    a, b = _settings_doc(), _settings_doc()
    assert (a.name, a.marker) == (b.name, b.marker)


def test_title_is_the_stable_identity_and_digest_is_the_marker():
    d = _settings_doc()
    key = f"terraform:{HOST}:acme/ws-controlled:workspace_settings"
    assert d.key == key
    assert d.name == stable_title("acme/ws-controlled-workspace-settings",
                                  "html", key)
    assert d.name.startswith("acme-ws-controlled-workspace-settings-")
    assert d.marker == d.provenance["content_digest"]
    assert len(d.marker) == 12


def test_a_config_change_is_a_new_marker_not_a_new_name():
    changed = {**WORKSPACE, "attributes": {**WORKSPACE["attributes"],
                                           "auto-apply": True}}
    a, b = _settings_doc(), _settings_doc(changed)
    assert a.content != b.content
    assert a.name == b.name, "one workspace must keep one evidence id"
    assert a.marker != b.marker


def test_documents_with_one_display_name_get_different_names():
    # "a-b/c" and "a/b-c" both read "a-b-c-workspace-settings"
    a = _settings_doc(org="a-b", name="c")
    b = _settings_doc(org="a", name="b-c")
    assert a.accepted and b.accepted
    assert a.name != b.name and a.key != b.key


def test_each_workspace_document_has_its_own_key():
    c = _attach(_connector(),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                            collections={"/workspaces/ws-abc123/runs": [TRAIL_RUN],
                                         "/policy-checks": [POLICY_CHECK]},
                            included=TRAIL_INCLUDED))
    docs = [d for d in c.fetch(WS_URL) if d.accepted]
    assert len(docs) == 3
    assert len({d.key for d in docs}) == len({d.name for d in docs}) == 3


def test_legacy_name_is_the_old_digest_title():
    d = _settings_doc()
    assert d.legacy_name == (
        f"acme-ws-controlled-workspace-settings-{d.marker}.html")
    assert d.legacy_name == _legacy_title(
        "acme/ws-controlled-workspace-settings", d.marker)


def test_org_document_is_keyed_by_org():
    c = _attach(_connector(), FakeSession(collections={"/policy-sets": []}))
    d = list(c.fetch("https://app.terraform.io/app/acme"))[0]
    assert d.accepted
    assert d.key == f"terraform:{HOST}:acme:policy_sets"
    assert d.name == stable_title("acme-policy-sets", "html", d.key)


def _redirect(old_url, new_url):
    req = urllib.request.Request(old_url, headers={"Authorization": "Bearer t"})
    return _StripAuthOnCrossHostRedirect().redirect_request(
        req, None, 302, "Found", {}, new_url)


def test_same_host_redirect_keeps_auth():
    new = _redirect("https://app.terraform.io/api/v2/a",
                    "https://app.terraform.io/api/v2/b")
    assert new.get_header("Authorization") == "Bearer t"


def test_cross_host_redirect_strips_auth():
    new = _redirect("https://app.terraform.io/api/v2/a",
                    "https://evil.example/api/v2/b")
    assert new.get_header("Authorization") is None


def test_http_downgrade_redirect_strips_auth():
    new = _redirect("https://app.terraform.io/api/v2/a",
                    "http://app.terraform.io/api/v2/b")
    assert new.get_header("Authorization") is None


# -- run history: change trail ------------------------------------------------

#: a run shaped like the live HCP response (relationships + status-timestamps)
TRAIL_RUN = {
    "id": "run-trail1",
    "type": "runs",
    "attributes": {
        "status": "applied",
        "source": "tfe-api",
        "trigger-reason": "manual",
        "auto-apply": False,
        "plan-only": False,
        "message": "change X",
        "status-timestamps": {
            "confirmed-at": "2026-10-12T10:47:59+00:00",
            "applied-at": "2026-10-12T10:48:05+00:00",
        },
    },
    "relationships": {
        "created-by": {"data": {"type": "users", "id": "user-1"}},
        "plan": {"data": {"type": "plans", "id": "plan-1"}},
        "configuration-version": {
            "data": {"type": "configuration-versions", "id": "cv-1"}},
    },
}
TRAIL_INCLUDED = [
    {"type": "users", "id": "user-1", "attributes": {"username": "alice"}},
    {"type": "plans", "id": "plan-1", "attributes": {
        "resource-additions": 2, "resource-changes": 1,
        "resource-destructions": 0}},
    {"type": "configuration-versions", "id": "cv-1",
     "attributes": {"source": "github"}},
]


def _trail_docs(run, included):
    c = _attach(_connector(include_workspace_settings=False,
                           include_policy_checks=False),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                            collections={"/workspaces/ws-abc123/runs": [run]},
                            included=included))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    return c, docs


def test_run_history_names_who_queued_and_what_changed():
    _, docs = _trail_docs(TRAIL_RUN, TRAIL_INCLUDED)
    assert docs[0].accepted
    body = docs[0].content.decode()
    assert "alice" in body                 # queued by
    assert "+2 ~1 -0" in body              # plan changes
    assert "github" in body                # configuration source
    assert "manually confirmed" in body
    assert "2026-10-12T10:47:59+00:00" in body


def test_run_history_requests_the_change_trail_includes():
    c, _ = _trail_docs(TRAIL_RUN, TRAIL_INCLUDED)
    assert any("include=created_by,plan,configuration_version" in q
               for q in c._http.queries)


def test_auto_apply_is_reported_as_no_confirmation_gate():
    run = {**TRAIL_RUN, "attributes": {**TRAIL_RUN["attributes"],
                                       "auto-apply": True}}
    _, docs = _trail_docs(run, TRAIL_INCLUDED)
    body = docs[0].content.decode()
    assert "auto-applied (no confirmation gate)" in body
    assert "manually confirmed" not in body


CONFIRMED_EVENTS = [
    {"type": "run-events", "id": "re-1", "attributes": {"action": "created"},
     "relationships": {"actor": {"data": None}}},
    {"type": "run-events", "id": "re-2", "attributes": {"action": "confirmed"},
     "relationships": {"actor": {"data": {"type": "users", "id": "user-2"}}}},
]
APPROVER = {"type": "users", "id": "user-2", "attributes": {"username": "bob"}}


def _trail_with_events(run, events, included):
    c = _attach(_connector(include_workspace_settings=False,
                           include_policy_checks=False),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                            collections={
                                "/workspaces/ws-abc123/runs": [run],
                                f"/runs/{run['id']}/run-events": events,
                            },
                            included=included))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    return c, docs


def test_manually_confirmed_run_names_the_confirmer():
    c, docs = _trail_with_events(TRAIL_RUN, CONFIRMED_EVENTS,
                                 TRAIL_INCLUDED + [APPROVER])
    body = docs[0].content.decode()
    assert "<td>manually confirmed</td><td>bob</td>" in body
    assert f"/runs/{TRAIL_RUN['id']}/run-events" in c._http.seen


def test_auto_applied_run_does_not_query_or_name_a_confirmer():
    run = {**TRAIL_RUN, "attributes": {**TRAIL_RUN["attributes"],
                                       "auto-apply": True}}
    c, docs = _trail_with_events(run, CONFIRMED_EVENTS,
                                 TRAIL_INCLUDED + [APPROVER])
    body = docs[0].content.decode()
    assert "bob" not in body
    assert not any("run-events" in p for p in c._http.seen)


def test_unreadable_run_events_leave_confirmer_unknown():
    c = _attach(_connector(include_workspace_settings=False,
                           include_policy_checks=False),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                            collections={"/workspaces/ws-abc123/runs": [TRAIL_RUN]},
                            fail={"/run-events": Forbidden("x")},
                            included=TRAIL_INCLUDED))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    assert docs[0].accepted
    assert "<td>manually confirmed</td><td>—</td>" in docs[0].content.decode()


def test_missing_included_resources_render_as_unknown_not_crash():
    _, docs = _trail_docs(TRAIL_RUN, [])
    assert docs[0].accepted
    body = docs[0].content.decode()
    assert "alice" not in body
    assert "—" in body


# -- robustness ----------------------------------------------------------------

def test_policy_sets_with_and_without_count_do_not_crash():
    sets = [
        {"id": "polset-1", "attributes": {"name": "b", "kind": "sentinel",
                                          "global": False, "policy-count": 2}},
        {"id": "polset-2", "attributes": {"name": "b", "kind": "sentinel",
                                          "global": False}},
    ]
    c = _attach(_connector(), FakeSession(
        collections={"/organizations/acme/policy-sets": sets}))
    docs = list(c.fetch("https://app.terraform.io/app/acme"))
    assert docs[0].accepted, docs[0].note


def _trail_with_failing_events(exc):
    c = _attach(_connector(include_workspace_settings=False,
                           include_policy_checks=False),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                            collections={"/workspaces/ws-abc123/runs": [TRAIL_RUN]},
                            fail={"/run-events": exc},
                            included=TRAIL_INCLUDED))
    return list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))


@pytest.mark.parametrize("exc", [
    RateLimited("x"),
    Unreachable("x", "timed out"),
    HttpStatusError("https://app.terraform.io/api/v2/runs/r/run-events", 503),
])
def test_transient_confirmer_failure_fails_the_whole_link(exc):
    # A transient failure must not change the body
    # (the title digest is the idempotency key), and the bridge retries a link
    # only when none of its documents uploaded. So the whole link fails: the
    # settings document must not upload either.
    c = _attach(_connector(include_policy_checks=False),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                            collections={"/workspaces/ws-abc123/runs": [TRAIL_RUN]},
                            fail={"/run-events": exc},
                            included=TRAIL_INCLUDED))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    assert len(docs) == 1
    assert not docs[0].accepted
    assert docs[0].skip == SkipReason.FETCH_FAILED


def test_run_history_body_is_identical_with_or_without_transient_noise():
    # A complete lookup uploads a body; a transient confirmer failure must
    # never upload a different body. It is skipped for retry instead.
    _, ok = _trail_with_events(TRAIL_RUN, CONFIRMED_EVENTS,
                               TRAIL_INCLUDED + [APPROVER])
    assert ok[0].accepted
    noisy = _trail_with_failing_events(RateLimited("x"))
    assert not noisy[0].accepted
    assert noisy[0].skip == SkipReason.FETCH_FAILED


def test_read_timeout_is_retried():
    session = TerraformSession("https://app.terraform.io/api/v2", "t")
    calls = []

    class _Resp:
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            return b'{"data": []}'

    class _Opener:
        def open(self, req, timeout=None):
            calls.append(1)
            if len(calls) == 1:
                raise TimeoutError("read timed out")
            return _Resp()

    import assurance.connectors.terraform as tf
    orig_build, orig_sleep = tf.urllib.request.build_opener, tf.time.sleep
    tf.urllib.request.build_opener = lambda *a: _Opener()
    tf.time.sleep = lambda s: None
    try:
        assert session.get_json("/organizations/acme") == {"data": []}
    finally:
        tf.urllib.request.build_opener, tf.time.sleep = orig_build, orig_sleep
    assert len(calls) == 2


def test_non_dict_policy_check_result_degrades_not_fail():
    checks = [{"id": "polchk-1",
               "attributes": {"status": "passed", "scope": "organization",
                              "result": [1, 2]}}]
    c = _attach(_connector(include_workspace_settings=False,
                           include_run_history=False),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                            collections={"/workspaces/ws-abc123/runs": [TRAIL_RUN],
                                         "/policy-checks": checks}))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    assert docs[0].accepted, docs[0].note


def test_confirmer_lookups_are_capped():
    runs = [{**TRAIL_RUN, "id": f"run-{i}"} for i in range(20)]
    c = _attach(_connector(include_workspace_settings=False,
                           include_policy_checks=False),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                            collections={"/workspaces/ws-abc123/runs": runs},
                            included=TRAIL_INCLUDED))
    list(c.fetch("https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    lookups = [q for q in c._http.queries if "run-events" in q]
    assert len(lookups) == CONFIRMER_LOOKUP_LIMIT


def test_next_link_to_another_host_is_not_followed_with_the_token():
    session = TerraformSession("https://app.terraform.io/api/v2", "secret")
    calls = []

    def fake_get_json(url):
        calls.append(url)
        return {"data": [{"id": "x"}],
                "links": {"next": "https://evil.example/api/v2/page2"}}

    session.get_json = fake_get_json
    items = session.get_collection("/organizations/acme/policy-sets", 50)
    assert len(calls) == 1 and items == [{"id": "x"}]
    session.get_json = fake_get_json
    calls.clear()
    items, _ = session.get_collection_included("/workspaces/ws-1/runs", 50)
    assert len(calls) == 1



def test_a_next_link_that_adds_nothing_stops_pagination():
    session = TerraformSession("https://app.terraform.io/api/v2", "secret")
    calls = []
    page = "https://app.terraform.io/api/v2/organizations/acme/policy-sets"

    def fake_get_json(url):
        calls.append(url)
        if len(calls) > 5:
            raise AssertionError("pagination did not stop")
        return {"data": [] if len(calls) > 1 else [{"id": "x"}],
                "links": {"next": page}}

    session.get_json = fake_get_json
    assert session.get_collection("/organizations/acme/policy-sets", 50) == [
        {"id": "x"}]
    assert len(calls) == 2
    calls.clear()
    items, _ = session.get_collection_included("/workspaces/ws-1/runs", 50)
    assert items == [{"id": "x"}] and len(calls) == 2


def test_null_plan_counts_render_as_zero():
    included = [i if i["type"] != "plans" else {**i, "attributes": {
        "resource-additions": None, "resource-changes": None,
        "resource-destructions": None}} for i in TRAIL_INCLUDED]
    _, docs = _trail_docs(TRAIL_RUN, included)
    body = docs[0].content.decode()
    assert "+0 ~0 -0" in body
    assert "None" not in body

# -- determinism -----------------------------------------------------------------

def test_non_dict_workspace_attributes_degrade_not_fail():
    ws = {**WORKSPACE, "attributes": 5}
    c = _attach(_connector(include_policy_checks=False, include_run_history=False),
                FakeSession(data={"/workspaces/ws-controlled": ws}))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    assert docs[0].accepted, docs[0].note


def test_list_status_timestamps_degrade_not_fail():
    run = {**TRAIL_RUN, "attributes": {**TRAIL_RUN["attributes"],
                                       "status-timestamps": [1, 2]}}
    _, docs = _trail_docs(run, TRAIL_INCLUDED)
    assert docs[0].accepted, docs[0].note


def test_non_dict_policy_set_attributes_degrade_not_fail():
    sets = [{"id": "polset-1", "attributes": 5}]
    c = _attach(_connector(), FakeSession(
        collections={"/organizations/acme/policy-sets": sets}))
    docs = list(c.fetch("https://app.terraform.io/app/acme"))
    assert docs[0].accepted, docs[0].note


def test_runs_are_read_once_for_both_documents():
    c = _attach(_connector(include_workspace_settings=False),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                            collections={"/workspaces/ws-abc123/runs": [RUN],
                                         "/policy-checks": [POLICY_CHECK]}))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    assert [d.provenance["evidence"] for d in docs if d.accepted] == [
        "policy_check", "run_history"]
    runs_reads = [q for q in c._http.queries if "/workspaces/ws-abc123/runs" in q]
    assert runs_reads == [
        "/workspaces/ws-abc123/runs?page%5Bsize%5D=20"
        "&include=created_by,plan,configuration_version"]


def test_policy_check_picks_newest_run_whatever_the_response_order():
    # The endpoint's order is not trusted; the body digest is the
    # evidence version, so a reordered response must give the same document.
    def run(rid, created, status):
        return _policy_run(rid, created, status, checks=["polchk-1"])

    old = run("run-old", "2026-10-01T10:00:00+00:00", "errored")
    new = run("run-new", "2026-10-12T10:00:00+00:00", "applied")

    def doc(runs):
        c = _attach(_connector(include_workspace_settings=False,
                               include_run_history=False),
                    FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                                collections={"/workspaces/ws-abc123/runs": runs,
                                             "/policy-checks": [POLICY_CHECK]}))
        d = list(c.fetch(
            "https://app.terraform.io/app/acme/workspaces/ws-controlled"))[0]
        return c, d

    c1, a = doc([old, new])
    c2, b = doc([new, old])
    assert a.marker == b.marker
    assert a.provenance["run_id"] == "run-new"
    assert "/runs/run-new/policy-checks" in c1._http.seen
    assert "/runs/run-old/policy-checks" not in c1._http.seen


# -- transport errors: every URLError, not only a timeout ---------------------


def _patched_opener(monkeypatch, open_fn):
    import assurance.connectors.terraform as tf

    class _Opener:
        def open(self, req, timeout=None):
            return open_fn(req)

    monkeypatch.setattr(tf.urllib.request, "build_opener", lambda *a: _Opener())
    monkeypatch.setattr(tf.time, "sleep", lambda s: None)


def test_unreachable_host_is_retried_then_raised_as_unreachable(monkeypatch):
    import urllib.error
    calls = []

    def open_fn(req):
        calls.append(1)
        raise urllib.error.URLError(OSError("Name or service not known"))

    _patched_opener(monkeypatch, open_fn)
    session = TerraformSession("https://app.terraform.io/api/v2", "secret")
    with pytest.raises(Unreachable) as info:
        session.get_json("/organizations/acme")
    assert len(calls) == 3
    assert "Name or service not known" in info.value.reason
    assert "secret" not in info.value.reason


def test_certificate_failure_is_not_retried(monkeypatch):
    import ssl
    import urllib.error
    calls = []

    def open_fn(req):
        calls.append(1)
        raise urllib.error.URLError(
            ssl.SSLCertVerificationError("certificate verify failed"))

    _patched_opener(monkeypatch, open_fn)
    session = TerraformSession("https://tfe.example.com/api/v2", "t")
    with pytest.raises(Unreachable):
        session.get_json("/organizations/acme")
    assert len(calls) == 1


@pytest.mark.parametrize("make_exc", [
    lambda: ConnectionResetError(54, "Connection reset by peer"),
    lambda: __import__("http.client").client.IncompleteRead(b"{\"da", 100),
])
def test_mid_read_failure_is_retried_then_unreachable(monkeypatch, make_exc):
    # A connection dropped during r.read()
    # is as transient as a read timeout and must be handled the same way.
    calls = []

    class _Resp:
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            raise make_exc()

    def open_fn(req):
        calls.append(1)
        return _Resp()

    _patched_opener(monkeypatch, open_fn)
    session = TerraformSession("https://app.terraform.io/api/v2", "secret")
    with pytest.raises(Unreachable) as info:
        session.get_json("/organizations/acme")
    assert len(calls) == 3
    assert "secret" not in info.value.reason
    assert len(info.value.reason) <= 120


def test_mid_read_reset_then_success_is_recovered(monkeypatch):
    calls = []

    class _Resp:
        headers = {}

        def __init__(self, fail):
            self.fail = fail

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n=-1):
            if self.fail:
                raise ConnectionResetError(54, "Connection reset by peer")
            return b'{"data": []}'

    def open_fn(req):
        calls.append(1)
        return _Resp(fail=len(calls) == 1)

    _patched_opener(monkeypatch, open_fn)
    session = TerraformSession("https://app.terraform.io/api/v2", "t")
    assert session.get_json("/organizations/acme") == {"data": []}
    assert len(calls) == 2


def test_exhausted_5xx_keeps_its_status_and_is_not_unreachable(monkeypatch):
    import urllib.error

    import assurance.connectors.terraform as tf

    calls = []

    def open_fn(req):
        calls.append(req.full_url)
        raise urllib.error.HTTPError(req.full_url, 503, "Unavailable", {}, None)

    _patched_opener(monkeypatch, open_fn)
    monkeypatch.setattr(tf.time, "sleep", lambda s: None)
    session = TerraformSession("https://app.terraform.io/api/v2", "t")
    with pytest.raises(HttpStatusError) as info:
        session.get_json("/organizations/acme")
    assert info.value.status == 503 and info.value.transient
    assert len(calls) == 3


@pytest.mark.parametrize("code", [400, 409, 422])
def test_unmapped_4xx_keeps_its_status_and_is_not_retried(monkeypatch, code):
    import urllib.error

    calls = []

    def open_fn(req):
        calls.append(req.full_url)
        raise urllib.error.HTTPError(req.full_url, code, "x", {}, None)

    _patched_opener(monkeypatch, open_fn)
    session = TerraformSession("https://app.terraform.io/api/v2", "t")
    with pytest.raises(HttpStatusError) as info:
        session.get_json("/organizations/acme")
    assert info.value.status == code and not info.value.transient
    assert len(calls) == 1


def test_unreachable_is_a_skip_naming_the_host_not_a_malformed_response():
    c = _attach(_connector(), FakeSession(
        fail={"/workspaces/": Unreachable("x", "Connection refused")}))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/w"))
    assert len(docs) == 1
    assert docs[0].skip is SkipReason.FETCH_FAILED
    assert "could not reach app.terraform.io" in docs[0].note
    assert "Connection refused" in docs[0].note
    assert "malformed" not in docs[0].note


def test_unreachable_during_confirmer_lookup_fails_the_link_naming_the_host():
    docs = _trail_with_failing_events(Unreachable("x", "timed out"))
    assert len(docs) == 1
    assert docs[0].skip is SkipReason.FETCH_FAILED
    assert "could not reach app.terraform.io (timed out)" in docs[0].note


def test_persistent_confirmer_errors_leave_confirmer_unknown_not_skipped():
    # Malformed or oversized pages recur on every poll; skipping for retry
    # would suppress run history forever, so the confirmer is left unknown.
    for exc in (MalformedResponse("x"), ResponseTooLarge("x"),
                ValueError("bad json")):
        docs = _trail_with_failing_events(exc)
        assert docs[0].accepted, (exc, docs[0].note)
        body = docs[0].content.decode()
        assert "<td>manually confirmed</td><td>—</td>" in body


def test_invalid_token_is_reported_as_a_token_problem():
    c = _attach(_connector(), FakeSession(
        fail={"/workspaces/ws-controlled": Unauthorized("x")}))
    docs = list(c.fetch(
        "https://app.terraform.io/app/acme/workspaces/ws-controlled"))
    assert docs[0].skip == SkipReason.FETCH_FAILED
    assert "token" in docs[0].note and "401" in docs[0].note


def test_401_is_unauthorized_not_forbidden():
    import urllib.error

    import assurance.connectors.terraform as tf

    class _Opener:
        def open(self, req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized",
                                         {}, None)

    orig = tf.urllib.request.build_opener
    tf.urllib.request.build_opener = lambda *a: _Opener()
    try:
        session = TerraformSession("https://app.terraform.io/api/v2", "t")
        with pytest.raises(Unauthorized):
            session.get_json("/organizations/acme")
    finally:
        tf.urllib.request.build_opener = orig
    assert not issubclass(Unauthorized, NotVisible)


def test_reserved_app_routes_are_not_organizations():
    c = _connector()
    for url in ("https://app.terraform.io/app/settings",
                "https://app.terraform.io/app/settings/profile",
                "https://app.terraform.io/app/organizations"):
        assert not c.matches(url), url


def test_policy_check_rows_are_in_a_stable_order():
    a = {"id": "polchk-a",
         "attributes": {"status": "passed", "scope": "organization"}}
    b = {"id": "polchk-b",
         "attributes": {"status": "soft_failed", "scope": "workspace"}}

    def doc(checks):
        c = _attach(_connector(include_workspace_settings=False,
                               include_run_history=False),
                    FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                                collections={"/workspaces/ws-abc123/runs": [TRAIL_RUN],
                                             "/policy-checks": checks}))
        return list(c.fetch(
            "https://app.terraform.io/app/acme/workspaces/ws-controlled"))[0]

    assert doc([a, b]).marker == doc([b, a]).marker


def test_run_history_order_is_stable_and_newest_first():
    def run(rid, created):
        return {**TRAIL_RUN, "id": rid,
                "attributes": {**TRAIL_RUN["attributes"], "auto-apply": True,
                               "created-at": created}}

    old = run("run-old", "2026-10-01T10:00:00+00:00")
    new = run("run-new", "2026-10-12T10:00:00+00:00")

    def body(runs):
        c = _attach(_connector(include_workspace_settings=False,
                               include_policy_checks=False),
                    FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                                collections={"/workspaces/ws-abc123/runs": runs},
                                included=TRAIL_INCLUDED))
        return list(c.fetch(
            "https://app.terraform.io/app/acme/workspaces/ws-controlled"))[0]

    a, b = body([old, new]), body([new, old])
    assert a.marker == b.marker
    text = a.content.decode()
    assert text.index("run-new") < text.index("run-old")


# -- policy results, outcomes and error naming ----------------------------------

WS_URL = "https://app.terraform.io/app/acme/workspaces/ws-controlled"
OPA_EVAL = {
    "id": "poleval-1", "type": "policy-evaluations",
    "attributes": {
        "status": "passed", "policy-kind": "opa",
        "result-count": {"advisory-failed": 0, "errored": 0,
                         "mandatory-failed": 0, "passed": 3},
    },
}


def _policy_doc(runs, collections=None, fail=None):
    c = _attach(_connector(include_workspace_settings=False,
                           include_run_history=False),
                FakeSession(data={"/workspaces/ws-controlled": WORKSPACE},
                            collections={"/workspaces/ws-abc123/runs": runs,
                                         **(collections or {})},
                            fail=fail))
    docs = list(c.fetch(WS_URL))
    assert len(docs) == 1
    return c, docs[0]


def test_opa_policy_evaluations_are_read_and_rendered():
    run = _policy_run("run-1", "2026-10-12T10:00:00Z", "applied",
                      stages=["ts-1"])
    c, doc = _policy_doc([run], {
        "/task-stages/ts-1/policy-evaluations": [OPA_EVAL]})
    assert doc.accepted
    body = doc.content.decode()
    assert "<td>Policy evaluation</td><td>opa</td><td>passed</td>" in body
    assert "<td>3</td>" in body
    assert doc.provenance["policy_evaluations"] == 1
    # the run lists no policy checks, so that endpoint is not asked
    assert "/runs/run-1/policy-checks" not in c._http.seen


def test_both_policy_sources_render_in_one_table():
    run = _policy_run("run-1", "2026-10-12T10:00:00Z", "applied",
                      checks=["polchk-1"], stages=["ts-1"])
    _, doc = _policy_doc([run], {
        "/runs/run-1/policy-checks": [POLICY_CHECK],
        "/task-stages/ts-1/policy-evaluations": [OPA_EVAL]})
    body = doc.content.decode()
    assert "Sentinel policy check" in body and "Policy evaluation" in body
    assert "Sentinel policy checks: 1 &middot; policy evaluations: 1" in body


def test_latest_run_without_policy_stage_falls_back_to_newest_with_results():
    latest = _policy_run("run-new", "2026-10-12T10:00:00Z", "errored",
                         planned=False)
    older = _policy_run("run-old", "2026-10-11T10:00:00Z", "applied",
                        checks=["polchk-1"])
    c, doc = _policy_doc([latest, older], {
        "/runs/run-old/policy-checks": [POLICY_CHECK]})
    body = doc.content.decode()
    assert doc.provenance["run_id"] == "run-old"
    assert ("run-old (applied), the most recent run with a recorded policy "
            "result") in body
    assert "The latest run is run-new (errored)." in body
    assert "/runs/run-new/policy-checks" not in c._http.seen


def test_applied_run_without_any_result_states_no_policy_set_was_enforced():
    run = _policy_run("run-1", "2026-10-12T10:00:00Z", "applied")
    _, doc = _policy_doc([run])
    body = doc.content.decode()
    assert "no policy set was enforced on it" in body
    assert "No policy checks ran on the latest run" not in body


def test_no_qualifying_run_names_the_latest_status_and_claims_nothing():
    runs = [_policy_run("run-2", "2026-10-12T10:00:00Z", "errored",
                        planned=False),
            _policy_run("run-1", "2026-10-11T10:00:00Z", "discarded",
                        planned=False)]
    _, doc = _policy_doc(runs)
    assert doc.accepted
    body = doc.content.decode()
    assert "None of the 2 most recent runs" in body
    assert "The latest run is run-2 (errored)." in body
    assert "no policy set was enforced" not in body


def test_no_change_run_without_results_is_inconclusive_so_an_older_run_is_used():
    newest = _policy_run("run-2", "2026-10-12T10:00:00Z",
                         "planned_and_finished")
    older = _policy_run("run-1", "2026-10-11T10:00:00Z", "applied",
                        checks=["polchk-1"])
    _, doc = _policy_doc([newest, older], {
        "/runs/run-1/policy-checks": [POLICY_CHECK]})
    assert doc.provenance["run_id"] == "run-1"


def test_run_still_in_its_policy_stage_is_passed_over():
    checking = _policy_run("run-2", "2026-10-12T10:00:00Z", "policy_checking",
                           checks=["polchk-2"])
    done = _policy_run("run-1", "2026-10-11T10:00:00Z", "applied",
                       checks=["polchk-1"])
    c, doc = _policy_doc([checking, done], {
        "/runs/run-1/policy-checks": [POLICY_CHECK]})
    assert doc.provenance["run_id"] == "run-1"
    assert "/runs/run-2/policy-checks" not in c._http.seen


def test_without_relationships_the_policy_endpoints_are_asked():
    # An older Terraform Enterprise may not list the relationships.
    run = {"id": "run-1", "type": "runs", "attributes": {
        "status": "applied", "created-at": "2026-10-12T10:00:00Z",
        "status-timestamps": {"planned-at": "x", "applying-at": "x"}}}
    c, doc = _policy_doc([run], {
        "/runs/run-1/policy-checks": [POLICY_CHECK],
        "/runs/run-1/task-stages": [{"id": "ts-1", "type": "task-stages"}],
        "/task-stages/ts-1/policy-evaluations": [OPA_EVAL]})
    assert doc.provenance["policy_checks"] == 1
    assert doc.provenance["policy_evaluations"] == 1
    assert "/runs/run-1/task-stages" in c._http.seen


def test_policy_result_requests_are_bounded():
    # Runs with run-task stages but no policy evaluation, none applied.
    runs = [_policy_run(f"run-{i:02d}", f"2026-10-{i + 1:02d}T10:00:00Z",
                        "planned_and_finished", stages=[f"ts-{i}"])
            for i in range(20)]
    c, doc = _policy_doc(runs)
    assert doc.accepted
    asked = [p for p in c._http.seen if p.endswith("/policy-evaluations")]
    assert len(asked) == POLICY_RUN_FETCH_LIMIT


def test_policy_check_rows_are_stable_across_response_order():
    run = _policy_run("run-1", "2026-10-12T10:00:00Z", "applied",
                      checks=["a", "b"], stages=["ts-1"])
    second = {**POLICY_CHECK, "id": "polchk-2"}
    _, a = _policy_doc([run], {"/policy-checks": [POLICY_CHECK, second],
                               "/policy-evaluations": [OPA_EVAL]})
    _, b = _policy_doc([run], {"/policy-checks": [second, POLICY_CHECK],
                               "/policy-evaluations": [OPA_EVAL]})
    assert a.marker == b.marker


def test_stable_4xx_on_policy_results_skips_only_that_document():
    run = _policy_run("run-1", "2026-10-12T10:00:00Z", "applied",
                      checks=["polchk-1"])
    c = _attach(_connector(), FakeSession(
        data={"/workspaces/ws-controlled": WORKSPACE},
        collections={"/workspaces/ws-abc123/runs": [run]},
        fail={"/policy-checks": HttpStatusError("u", 422)}))
    docs = list(c.fetch(WS_URL))
    by = {d.provenance.get("evidence"): d for d in docs}
    assert by["workspace_settings"].accepted and by["run_history"].accepted
    assert by["policy_check"].skip is SkipReason.FETCH_FAILED
    assert "HTTP 422" in by["policy_check"].note


def test_5xx_on_policy_results_fails_the_whole_link():
    run = _policy_run("run-1", "2026-10-12T10:00:00Z", "applied",
                      checks=["polchk-1"])
    c = _attach(_connector(), FakeSession(
        data={"/workspaces/ws-controlled": WORKSPACE},
        collections={"/workspaces/ws-abc123/runs": [run]},
        fail={"/policy-checks": HttpStatusError(
            "https://app.terraform.io/api/v2/runs/run-1/policy-checks", 503)}))
    docs = list(c.fetch(WS_URL))
    assert len(docs) == 1 and not docs[0].accepted
    assert "HTTP 503 for /api/v2/runs/run-1/policy-checks" in docs[0].note
    assert "after 3 attempts" in docs[0].note


@pytest.mark.parametrize("status, note", [
    (400, "HTTP 400"), (409, "HTTP 409"), (422, "HTTP 422")])
def test_unmapped_4xx_on_the_workspace_names_the_status(status, note):
    c = _attach(_connector(), FakeSession(fail={
        "/workspaces/": HttpStatusError(
            "https://app.terraform.io/api/v2/organizations/acme/workspaces/w",
            status)}))
    docs = list(c.fetch("https://app.terraform.io/app/acme/workspaces/w"))
    assert len(docs) == 1
    assert note in docs[0].note
    assert "malformed" not in docs[0].note


def test_unexpected_error_is_named_by_type_not_called_malformed():
    c = _attach(_connector(), FakeSession(
        fail={"/workspaces/": KeyError("boom")}))
    docs = list(c.fetch("https://app.terraform.io/app/acme/workspaces/w"))
    assert "unexpected KeyError" in docs[0].note


def test_invalid_json_is_named_as_such():
    c = _attach(_connector(), FakeSession(
        fail={"/workspaces/": ValueError("Expecting value")}))
    docs = list(c.fetch("https://app.terraform.io/app/acme/workspaces/w"))
    assert docs[0].skip is SkipReason.FETCH_FAILED
    assert "not valid JSON" in docs[0].note or "not JSON" in docs[0].note


def test_stable_4xx_on_confirmer_leaves_it_unknown():
    docs = _trail_with_failing_events(HttpStatusError("u", 409))
    assert docs[0].accepted
    assert "<td>manually confirmed</td><td>—</td>" in docs[0].content.decode()


def test_workspace_without_an_id_records_why_documents_are_missing():
    ws = {k: v for k, v in WORKSPACE.items() if k != "id"}
    c = _attach(_connector(), FakeSession(
        data={"/workspaces/ws-controlled": ws}))
    docs = list(c.fetch(WS_URL))
    assert docs[0].accepted  # the settings still upload
    assert docs[1].skip is SkipReason.FETCH_FAILED
    assert "without an id" in docs[1].note
    assert len(docs) == 2


@pytest.mark.parametrize("attrs, label", [
    ({"status": "applied", "auto-apply": True},
     "auto-applied (no confirmation gate)"),
    ({"status": "applied", "auto-apply": False}, "manually confirmed"),
    ({"status": "planned_and_finished", "auto-apply": True},
     "no changes to apply"),
    ({"status": "planned_and_finished", "plan-only": True},
     "plan only (no apply)"),
    ({"status": "discarded", "auto-apply": False}, "discarded (not applied)"),
    ({"status": "errored"}, "errored (not applied)"),
    ({"status": "errored", "status-timestamps": {"applying-at": "x"}},
     "errored during apply (may be partly applied)"),
    ({"status": "canceled"}, "canceled (not applied)"),
    ({"status": "policy_soft_failed"},
     "stopped by a soft-mandatory policy (not applied)"),
    ({"status": "planning", "auto-apply": True}, "in progress (planning)"),
    ({}, "in progress (unknown status)"),
])
def test_outcome_is_decided_from_status_first(attrs, label):
    from assurance.connectors.terraform import _approval
    assert _approval(attrs) == label


def test_a_no_change_run_on_an_auto_apply_workspace_is_not_called_auto_applied():
    run = {**TRAIL_RUN, "attributes": {**TRAIL_RUN["attributes"],
                                       "status": "planned_and_finished",
                                       "auto-apply": True}}
    c, docs = _trail_with_events(run, CONFIRMED_EVENTS,
                                 TRAIL_INCLUDED + [APPROVER])
    body = docs[0].content.decode()
    assert "no changes to apply" in body
    assert "auto-applied" not in body
    assert not any("run-events" in p for p in c._http.seen)


def test_settings_document_omits_point_in_time_fields():
    busy = {**WORKSPACE, "attributes": {**WORKSPACE["attributes"],
                                        "locked": True, "resource-count": 99,
                                        "latest-change-at": "2026-10-13"}}

    def settings(ws):
        c = _attach(_connector(include_policy_checks=False,
                               include_run_history=False),
                    FakeSession(data={"/workspaces/ws-controlled": ws}))
        return list(c.fetch(WS_URL))[0]

    a, b = settings(WORKSPACE), settings(busy)
    body = b.content.decode()
    assert "Locked" not in body and "Resource count" not in body
    assert "Latest change" not in body
    assert a.marker == b.marker  # an apply does not mint a new version


def test_a_run_without_an_id_is_passed_over_not_fatal():
    broken = _policy_run("run-x", "2026-10-13T10:00:00Z", "applied",
                         checks=["polchk-9"])
    del broken["id"]
    good = _policy_run("run-1", "2026-10-12T10:00:00Z", "applied",
                       checks=["polchk-1"])
    c = _attach(_connector(), FakeSession(
        data={"/workspaces/ws-controlled": WORKSPACE},
        collections={"/workspaces/ws-abc123/runs": [broken, good],
                     "/runs/run-1/policy-checks": [POLICY_CHECK]}))
    docs = list(c.fetch(WS_URL))
    assert [d.accepted for d in docs] == [True, True, True]
    policy = next(d for d in docs if d.provenance["evidence"] == "policy_check")
    assert policy.provenance["run_id"] == "run-1"
