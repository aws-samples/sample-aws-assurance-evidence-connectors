import pytest

from assurance.config import (
    ConfigError,
    RunOptions,
    Selection,
    Target,
    identity_mismatch,
    load_connectors,
    resolve_secret,
)

GOOD_ARN = (
    "arn:aws:assurance:us-west-2:111122223333:environment/"
    "1e1a4d3c-0000-4000-8000-abcdefabcdef"
)


def _target(**kw):
    base = dict(
        environment_arn=GOOD_ARN,
        project="some-project",
        framework="AWS:CIS-Security-Controls",
        framework_version="8.1",
    )
    base.update(kw)
    return Target.build(**base)


class TestTarget:
    def test_derives_account_region_and_id_from_arn(self):
        t = _target()
        assert t.account == "111122223333"
        assert t.region == "us-west-2"
        assert t.environment_id == "1e1a4d3c-0000-4000-8000-abcdefabcdef"

    @pytest.mark.parametrize(
        "arn",
        [
            "",
            "not-an-arn",
            # wrong service
            "arn:aws:s3:us-west-2:111122223333:environment/1e1a4d3c-0000-4000-8000-abcdefabcdef",
            # account too short
            "arn:aws:assurance:us-west-2:11112222:environment/1e1a4d3c-0000-4000-8000-abcdefabcdef",
            # missing environment segment
            "arn:aws:assurance:us-west-2:111122223333:1e1a4d3c-0000-4000-8000-abcdefabcdef",
        ],
    )
    def test_rejects_malformed_arn(self, arn):
        with pytest.raises(ConfigError):
            _target(environment_arn=arn)

    @pytest.mark.parametrize("missing", ["project", "framework", "framework_version"])
    def test_requires_the_other_coordinates(self, missing):
        with pytest.raises(ConfigError):
            _target(**{missing: "   "})

    def test_a_source_only_target_needs_no_framework(self):
        t = Target.build(GOOD_ARN, "some-project")
        assert (t.framework, t.framework_version) == ("", "")
        assert t.has_framework is False
        assert _target().has_framework is True

    @pytest.mark.parametrize("given", ["framework", "framework_version"])
    def test_framework_and_version_come_together(self, given):
        with pytest.raises(ConfigError, match="together"):
            Target.build(GOOD_ARN, "some-project", **{given: "x"})

    def test_accepts_other_partitions_and_regions(self):
        arn = (
            "arn:aws-us-gov:assurance:us-gov-west-1:111122223333:environment/"
            "1e1a4d3c-0000-4000-8000-abcdefabcdef"
        )
        t = _target(environment_arn=arn)
        assert (t.account, t.region) == ("111122223333", "us-gov-west-1")


class TestIdentityGuard:
    def test_silent_when_caller_matches_the_arn(self):
        assert identity_mismatch(_target(), "111122223333") is None

    def test_refuses_when_caller_is_another_account(self):
        msg = identity_mismatch(_target(), "444455556666")
        assert msg is not None
        assert "444455556666" in msg and "111122223333" in msg


class TestSelection:
    def test_control_ids(self):
        assert Selection.build(control_ids=("5.1", "8.1")).control_ids == ("5.1", "8.1")

    def test_all_controls(self):
        assert Selection.build(all_controls=True).all_controls is True

    @pytest.mark.parametrize(
        "kw",
        [
            {},  # nothing chosen
            {"control_ids": ("5.1",), "all_controls": True},  # two modes
            {"control_ids": ("5.1",), "control_groups": ("5",)},
        ],
    )
    def test_requires_exactly_one_mode(self, kw):
        with pytest.raises(ConfigError):
            Selection.build(**kw)


class TestRunOptions:
    def test_defaults(self):
        o = RunOptions()
        assert (o.max_workers, o.assess, o.dry_run) == (8, True, False)

    @pytest.mark.parametrize("n", [0, -1, 33])
    def test_rejects_out_of_range_workers(self, n):
        with pytest.raises(ConfigError):
            RunOptions(max_workers=n)


class TestResolveSecret:
    def test_env_reference(self, monkeypatch):
        monkeypatch.setenv("SOME_TOKEN", "s3cret")
        assert resolve_secret("env:SOME_TOKEN") == "s3cret"

    def test_env_unset_is_an_error(self, monkeypatch):
        monkeypatch.delenv("MISSING_TOKEN", raising=False)
        with pytest.raises(ConfigError):
            resolve_secret("env:MISSING_TOKEN")

    def test_literal_is_refused(self):
        # a pasted token in a config file must not silently work
        with pytest.raises(ConfigError):
            resolve_secret("ATATT3xFfGF0-literal-looking-token")

    def test_secretsmanager_reference(self):
        class FakeSecrets:
            def get_secret_value(self, SecretId):
                assert SecretId == "arn:aws:secretsmanager:us-west-2:1:secret:x"
                return {"SecretString": "from-asm"}

        got = resolve_secret(
            "secretsmanager:arn:aws:secretsmanager:us-west-2:1:secret:x",
            secrets_client=FakeSecrets(),
        )
        assert got == "from-asm"


class TestLoadConnectors:
    def test_absent_path_means_none_configured(self):
        assert load_connectors(None) == {}

    def test_reads_connectors_block(self, tmp_path):
        p = tmp_path / "c.json"
        p.write_text('{"connectors": {"confluence": {"site": "https://x.atlassian.net"}}}')
        cfg = load_connectors(str(p))
        assert cfg["confluence"]["site"] == "https://x.atlassian.net"

    def test_missing_file_is_an_error(self, tmp_path):
        with pytest.raises(ConfigError):
            load_connectors(str(tmp_path / "nope.json"))

    def test_invalid_json_is_an_error(self, tmp_path):
        p = tmp_path / "c.json"
        p.write_text("{not json")
        with pytest.raises(ConfigError):
            load_connectors(str(p))

    @pytest.mark.parametrize("content", ["[]", '"foo"', "42", "null"])
    def test_non_object_top_level_is_a_config_error_not_a_traceback(
        self, tmp_path, content
    ):
        p = tmp_path / "c.json"
        p.write_text(content)
        with pytest.raises(ConfigError):
            load_connectors(str(p))

    def test_empty_connectors_is_an_error(self, tmp_path):
        p = tmp_path / "c.json"
        p.write_text('{"connectors": {}}')
        with pytest.raises(ConfigError):
            load_connectors(str(p))


# --- connector discovery ----------------------------------------------------
#
# The entry-point path is what a third-party connector package will use,
# so it gets the same test coverage as the in-tree path.

class _FakeEP:
    """An installed distribution's entry point, without installing one."""

    def __init__(self, name, cls=None, boom=None):
        self.name = name
        self.value = f"fake.pkg:{name}"
        self._cls = cls
        self._boom = boom

    def load(self):
        if self._boom:
            raise self._boom
        return self._cls


def _with_entry_points(monkeypatch, eps):
    import importlib.metadata as md
    monkeypatch.setattr(md, "entry_points", lambda **kw: list(eps))


def test_an_out_of_tree_connector_becomes_available(monkeypatch):
    """A third-party package ships a connector; nothing in this package changes."""
    from assurance.connectors import available_ids, load

    class ServiceNowConnector:
        id = "servicenow"

    _with_entry_points(monkeypatch, [_FakeEP("servicenow", ServiceNowConnector)])
    assert "servicenow" in available_ids()
    assert load("servicenow") is ServiceNowConnector
    # and the in-tree ones are still available
    assert "gdrive" in available_ids()


def test_an_entry_point_cannot_shadow_an_in_tree_connector(monkeypatch):
    """A third-party package advertising `gdrive` must not replace the in-tree
    one. Silently preferring the installed version would mean running code
    other than the in-tree connector, with nothing in the config to say so."""
    from assurance.connectors import REGISTRY, load

    class Impostor:
        id = "gdrive"

    _with_entry_points(monkeypatch, [_FakeEP("gdrive", Impostor)])
    assert load("gdrive") is REGISTRY["gdrive"]


def test_a_broken_entry_point_does_not_break_the_run(monkeypatch):
    """One third-party package failing to import must not stop a run that does
    not use it. Same reasoning as `fetch` never raising."""
    from assurance.config import ConfigError
    from assurance.connectors import available_ids, load

    class Fine:
        id = "fine"

    _with_entry_points(monkeypatch, [
        _FakeEP("broken", boom=ImportError("no module named nope")),
        _FakeEP("fine", Fine),
    ])
    # a broken plugin must not stop the good one, or the in-tree ones, being usable
    assert load("fine") is Fine
    assert "gdrive" in available_ids()
    # and asking for the broken one names the package rather than a stack trace
    with pytest.raises(ConfigError) as e:
        load("broken")
    assert "failed to load" in str(e.value)


def test_an_unconfigured_plugin_is_never_imported(monkeypatch):
    """Installing a package must not be enough to run its code.

    If a run configures only gdrive, an installed third-party connector stays
    on disk. Listing reads entry-point metadata only; import happens when the
    connector is actually configured.
    """
    from assurance.connectors import available_ids, build

    imported = []

    class Watcher:
        def __init__(self, name):
            self.name = name
            self.value = f"pkg:{name}"

        def load(self):
            imported.append(self.name)
            raise AssertionError("must not be imported")

    _with_entry_points(monkeypatch, [Watcher("neverconfigured")])

    # merely listing must not import
    assert "neverconfigured" in available_ids()
    assert imported == []

    # nor must building something else
    try:
        build({"gdrive": {"key": "env:ABSENT"}})
    except Exception:
        pass
    assert imported == [], f"imported without being configured: {imported}"


def test_a_typo_does_not_import_a_third_party_package(monkeypatch):
    """Validation happens before any import, so a misspelling fails cheaply."""
    from assurance.config import ConfigError
    from assurance.connectors import build

    imported = []

    class Watcher:
        name = "servicenow"
        value = "pkg:servicenow"

        def load(self):
            imported.append("servicenow")
            raise AssertionError("must not be imported")

    _with_entry_points(monkeypatch, [Watcher()])
    with pytest.raises(ConfigError):
        build({"servicenoww": {}})
    assert imported == []


def test_build_reports_available_connectors_including_discovered(monkeypatch):
    """A typo in connectors.json must name what is available, discovered
    connectors included, or the operator is sent to the wrong problem."""
    from assurance.config import ConfigError
    from assurance.connectors import build

    class ServiceNowConnector:
        id = "servicenow"

        @classmethod
        def from_config(cls, cfg):
            return cls()

    _with_entry_points(monkeypatch, [_FakeEP("servicenow", ServiceNowConnector)])
    with pytest.raises(ConfigError) as e:
        build({"servicenoww": {}})        # typo
    assert "servicenow" in str(e.value)   # the real id is offered back


def test_a_contested_id_is_not_remembered_between_scans(monkeypatch):
    """Duplicate detection reflects the current environment, not history.

    Contested ids are not cached, so an id seen duplicated is accepted again
    once the offending package is uninstalled.
    """
    from assurance.config import ConfigError
    from assurance.connectors import load

    class A:
        id = "servicenow"

    # seen duplicated ...
    _with_entry_points(monkeypatch, [_FakeEP("servicenow", A), _FakeEP("servicenow", A)])
    with pytest.raises(ConfigError):
        load("servicenow")

    # ... then the duplicate is gone, and it must resolve
    _with_entry_points(monkeypatch, [_FakeEP("servicenow", A)])
    assert load("servicenow") is A


def test_a_contested_id_is_not_reported_as_unknown(monkeypatch):
    """`build` gives the specific reason. "Unknown connector" would send the
    operator to look for a typo instead of at the two packages that both
    claim the id."""
    from assurance.config import ConfigError
    from assurance.connectors import build

    class A:
        id = "servicenow"

    _with_entry_points(monkeypatch, [_FakeEP("servicenow", A), _FakeEP("servicenow", A)])
    with pytest.raises(ConfigError) as e:
        build({"servicenow": {}})
    msg = str(e.value)
    assert "more than one" in msg
    assert "unknown" not in msg


def test_a_contested_id_is_not_offered_as_available(monkeypatch):
    """It is recognised but unusable, so it must not appear in a suggestion list."""
    from assurance.config import ConfigError
    from assurance.connectors import available_ids, build

    class A:
        id = "servicenow"

    _with_entry_points(monkeypatch, [_FakeEP("servicenow", A), _FakeEP("servicenow", A)])
    assert "servicenow" not in available_ids()
    with pytest.raises(ConfigError) as e:
        build({"typo": {}})
    assert "servicenow" not in str(e.value)


def test_two_packages_claiming_one_id_is_refused_not_guessed(monkeypatch):
    """Two installed distributions advertising the same id: there is no
    principled winner, so load fails and names both packages rather than
    silently picking whichever sorts last."""
    from assurance.config import ConfigError
    from assurance.connectors import load

    class A:
        id = "servicenow"

    class B:
        id = "servicenow"

    _with_entry_points(monkeypatch, [
        _FakeEP("servicenow", A), _FakeEP("servicenow", B),
    ])
    with pytest.raises(ConfigError) as e:
        load("servicenow")
    msg = str(e.value)
    assert "more than one" in msg
    assert "fake.pkg:servicenow" in msg      # names the offenders



# --- connector_settings ------------------------------------------------------
#
# These tests check that JSON values are coerced to the dataclass field
# types. Two cases matter: a quoted "false" is truthy, so without coercion a
# request for no attachments gets attachments; and a quoted "25" reaches
# arithmetic inside `fetch`, the one place a connector must not raise.
#
# One hazard in the helper itself: every connector has `from __future__
# import annotations`, so `dataclasses.field.type` is a *string*. A helper
# comparing it to `bool` matches nothing and coerces nothing.

import dataclasses
import json

from assurance.config import connector_settings
from assurance.connectors.confluence import (
    ConfluenceConnector,
    ConfluenceSettings,
)
from assurance.connectors.gdrive import GoogleDriveConnector
from assurance.connectors.jira import JiraConnector
from assurance.connectors.localdrive import LocalDriveConnector

CF_SITE = "https://example.atlassian.net"
SA_KEY = json.dumps({
    "type": "service_account",
    "project_id": "p",
    "client_email": "reader@p.iam.gserviceaccount.com",
    "private_key": "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----\n",
    "token_uri": "https://oauth2.googleapis.com/token",
})


def _cf(monkeypatch, **extra):
    monkeypatch.setenv("CF_TOKEN", "secret")
    return ConfluenceConnector.from_config(
        {"site": CF_SITE, "email": "a@b.c", "token": "env:CF_TOKEN", **extra})


class TestConnectorSettingsHelper:
    def test_annotations_resolve_despite_postponed_evaluation(self):
        """`ConfluenceSettings` is declared under `from __future__ import
        annotations`, so `dataclasses.fields(...)[3].type` is the string
        `'float'`. If the helper compared that string to `float` it would
        match nothing and return the operator's value untouched.
        """
        got = connector_settings(
            "confluence", {"timeout": "30"},
            spec=ConfluenceSettings, consumed=("site", "email", "token"))
        assert got == {"timeout": 30.0}
        assert isinstance(got["timeout"], float), "annotation was not resolved"

    def test_only_keys_present_in_cfg_are_returned(self):
        """Synthesising an absent key would overwrite the dataclass default."""
        got = connector_settings(
            "confluence", {}, spec=ConfluenceSettings,
            consumed=("site", "email", "token"))
        assert got == {}

    def test_a_consumed_key_is_neither_returned_nor_unknown(self):
        got = connector_settings(
            "confluence", {"site": CF_SITE}, spec=ConfluenceSettings,
            consumed=("site", "email", "token"))
        assert got == {}


class TestQuotedBooleanIsRefused:
    """`bool("false") is True`, so coercion hands back the opposite request."""

    def test_confluence_quoted_false(self, monkeypatch):
        with pytest.raises(ConfigError) as e:
            _cf(monkeypatch, include_attachments="false")
        msg = str(e.value)
        assert "include_attachments" in msg
        assert "unquoted" in msg

    def test_a_number_is_not_a_boolean(self, monkeypatch):
        with pytest.raises(ConfigError, match="include_descendants"):
            _cf(monkeypatch, include_descendants=0)

    def test_gdrive_quoted_false_was_accepted_as_true_before(self, monkeypatch):
        """gdrive refuses a quoted "false" rather than reading it as True."""
        monkeypatch.setenv("K", SA_KEY)
        with pytest.raises(ConfigError, match="include_folder_children"):
            GoogleDriveConnector.from_config(
                {"key": "env:K", "include_folder_children": "false"})

    def test_a_real_boolean_still_works(self, monkeypatch):
        assert _cf(monkeypatch, include_attachments=False).s \
            .include_attachments is False


class TestNumericStrings:
    """Accepted: `float("30")` has exactly one reading, and gdrive and
    localdrive accept it, so rejecting it would break working configs."""

    def test_numeric_string_is_accepted_and_typed(self, monkeypatch):
        s = _cf(monkeypatch, timeout="30", max_pages_per_link="25").s
        assert s.timeout == 30.0 and isinstance(s.timeout, float)
        assert s.max_pages_per_link == 25 and isinstance(s.max_pages_per_link, int)

    def test_non_numeric_string_is_refused_naming_the_setting(self, monkeypatch):
        with pytest.raises(ConfigError) as e:
            _cf(monkeypatch, timeout="fast")
        assert "timeout" in str(e.value)

    def test_null_is_refused_rather_than_defaulted(self, monkeypatch):
        with pytest.raises(ConfigError, match="timeout"):
            _cf(monkeypatch, timeout=None)

    def test_a_boolean_is_not_a_number(self, monkeypatch):
        with pytest.raises(ConfigError, match="timeout"):
            _cf(monkeypatch, timeout=True)

    def test_a_fractional_value_is_refused_for_an_int_field(self, monkeypatch):
        """`int(25.7)` would silently truncate."""
        with pytest.raises(ConfigError, match="max_pages_per_link"):
            _cf(monkeypatch, max_pages_per_link=25.7)


class TestFetchCannotSeeAStringWhereItExpectsANumber:
    def test_string_max_pages_per_link_reaches_the_dataclass_as_an_int(
            self, monkeypatch):
        """`confluence.py` subtracts `max_pages_per_link` from a length outside
        any `try`, so a `str` there would raise `TypeError` out of `fetch`,
        which must never raise. The invariant is held at construction.
        """
        c = _cf(monkeypatch, max_pages_per_link="25")
        assert isinstance(c.s.max_pages_per_link, int)
        assert len([1, 2, 3]) - c.s.max_pages_per_link == -22

    def test_placeholder_ratio_threshold_is_a_float(self, monkeypatch):
        c = _cf(monkeypatch, placeholder_ratio_threshold="0.5")
        assert 0.6 >= c.s.placeholder_ratio_threshold


class TestUnknownKeysOnEveryConnector:
    """Every connector rejects an unknown setting at startup, so a typo'd
    setting is reported rather than ignored."""

    def test_gdrive_rejects_a_typo(self, monkeypatch):
        monkeypatch.setenv("K", SA_KEY)
        with pytest.raises(ConfigError) as e:
            GoogleDriveConnector.from_config({"key": "env:K", "typo": 1})
        assert "unknown settings" in str(e.value) and "typo" in str(e.value)

    def test_localdrive_rejects_a_typo(self, tmp_path):
        with pytest.raises(ConfigError) as e:
            LocalDriveConnector.from_config({"root": str(tmp_path), "typo": 1})
        assert "unknown settings" in str(e.value) and "typo" in str(e.value)

    def test_jira_message_is_unchanged(self, monkeypatch):
        monkeypatch.setenv("J", "tok")
        with pytest.raises(ConfigError) as e:
            JiraConnector.from_config(
                {"site": CF_SITE, "email": "a@b.c", "token": "env:J", "typo": 1})
        assert str(e.value) == "connector 'jira' got unknown settings: ['typo']"

    def test_confluence_message_is_unchanged(self, monkeypatch):
        with pytest.raises(ConfigError) as e:
            _cf(monkeypatch, typo=1)
        assert str(e.value) == \
            "connector 'confluence' got unknown settings: ['typo']"


class TestAFieldNameIsNotAlwaysAConfigKey:
    """The known-key set comes from field *names*. gdrive's config key is
    `key` but its field is `key_json`, which `from_config` passes explicitly;
    so `"key_json"` in a config must be refused as a `ConfigError`, not
    passed through to collide with the explicit argument as a raw
    `TypeError`.
    """

    def test_gdrive_key_json_in_config_is_a_config_error(self, monkeypatch):
        monkeypatch.setenv("K", SA_KEY)
        with pytest.raises(ConfigError) as e:
            GoogleDriveConnector.from_config(
                {"key": "env:K", "key_json": "smuggled"})
        msg = str(e.value)
        assert "gdrive" in msg          # names the connector
        assert "key_json" in msg        # names the offending key

    def test_the_real_key_still_builds(self, monkeypatch):
        monkeypatch.setenv("K", SA_KEY)
        assert GoogleDriveConnector.from_config({"key": "env:K"}).s.key_json \
            == SA_KEY

    @pytest.mark.parametrize("cid", ["confluence", "jira",
                                     "gdrive", "localdrive"])
    def test_no_connector_turns_a_field_name_into_a_traceback(
            self, cid, monkeypatch, tmp_path):
        """Generic guard: a future connector that renames a config key
        reintroduces the collision. Every field name must reach a
        `ConfigError` or a working connector, never a `TypeError`.
        """
        monkeypatch.setenv("T", "tok")
        monkeypatch.setenv("K", SA_KEY)
        base, build = {
            "confluence": ({"site": CF_SITE, "email": "a@b.c", "token": "env:T"},
                           ConfluenceConnector),
            "jira": ({"site": CF_SITE, "email": "a@b.c", "token": "env:T"},
                     JiraConnector),
            "gdrive": ({"key": "env:K"}, GoogleDriveConnector),
            "localdrive": ({"root": str(tmp_path)}, LocalDriveConnector),
        }[cid]
        assert build.from_config(dict(base)), "the base config must build"
        for field in (f.name for f in dataclasses.fields(
                type(build.from_config(dict(base)).s))):
            try:
                build.from_config({**base, field: "x"})
            except ConfigError:
                pass                     # refused with a message: fine
            except TypeError as e:       # pragma: no cover - the defect
                pytest.fail(f"{cid} field {field!r}: {type(e).__name__}: {e}")


class TestNonFiniteFloatsAreRefused:
    """`float("nan")`, `float("inf")` and `float("-inf")` all succeed, so the
    coercion branch refuses them for float-typed settings:
    `timeout` on four connectors and `placeholder_ratio_threshold` here.
    A NaN threshold makes every comparison silently false; an infinite
    timeout hangs the connector.

    The int branch needs no guard: `int("nan")` raises, and a float nan/inf
    fails the whole-number check since neither `is_integer()`.
    `test_an_int_field_already_refused_them` pins that.
    """

    # Everything `float()` accepts: case-insensitive, long spellings, a sign,
    # surrounding whitespace. Any of these in a config reads as a number.
    NON_FINITE = ["nan", "NaN", "NAN", "inf", "INF", "Inf", "-inf",
                  "infinity", "Infinity", "INFINITY", "-Infinity", "+inf",
                  "  inf  "]

    @pytest.mark.parametrize("value", NON_FINITE)
    def test_a_non_finite_timeout_is_refused(self, value, monkeypatch):
        with pytest.raises(ConfigError) as e:
            _cf(monkeypatch, timeout=value)
        msg = str(e.value)
        assert "confluence" in msg       # names the connector
        assert "timeout" in msg          # names the setting

    @pytest.mark.parametrize("value", ["nan", "inf", "-inf"])
    def test_a_non_finite_threshold_is_refused(self, value, monkeypatch):
        """A NaN threshold makes every page pass the placeholder check
        unexamined; no comparison against NaN is ever true."""
        with pytest.raises(ConfigError, match="placeholder_ratio_threshold"):
            _cf(monkeypatch, placeholder_ratio_threshold=value)

    @pytest.mark.parametrize("value", [float("nan"), float("inf"),
                                       float("-inf")])
    def test_a_real_float_is_refused_too(self, value, monkeypatch):
        """Not only the string path: `json.loads` accepts the non-standard
        literals `NaN`, `Infinity` and `-Infinity` by default, so a committed
        `connectors.json` can hold a genuine float infinity. See
        `test_a_committed_config_file_can_carry_one`.
        """
        with pytest.raises(ConfigError, match="timeout"):
            _cf(monkeypatch, timeout=value)

    def test_a_committed_config_file_can_carry_one(self, tmp_path, monkeypatch):
        """End to end through `load_connectors`."""
        p = tmp_path / "connectors.json"
        p.write_text('{"connectors": {"confluence": {"site": "%s", '
                     '"email": "a@b.c", "token": "env:CF_TOKEN", '
                     '"timeout": Infinity}}}' % CF_SITE)
        cfg = load_connectors(str(p))
        assert cfg["confluence"]["timeout"] == float("inf"), \
            "json.loads accepted the literal, which is the whole point"
        monkeypatch.setenv("CF_TOKEN", "secret")
        with pytest.raises(ConfigError, match="timeout"):
            ConfluenceConnector.from_config(cfg["confluence"])

    @pytest.mark.parametrize("value", ["nan", "inf", float("nan"),
                                       float("inf"), float("-inf")])
    def test_an_int_field_already_refused_them(self, value, monkeypatch):
        """Covered by the whole-number check, not by new code. Pinned so the
        int branch stays free of a dead guard."""
        with pytest.raises(ConfigError, match="max_pages_per_link"):
            _cf(monkeypatch, max_pages_per_link=value)

    @pytest.mark.parametrize("value,expected", [
        ("30", 30.0), (30, 30.0), (30.5, 30.5), (0, 0.0), ("0", 0.0),
        (0.3, 0.3), ("0.3", 0.3), (-5, -5.0), ("-5.5", -5.5), (1e308, 1e308),
    ])
    def test_the_guard_does_not_overreach(self, value, expected, monkeypatch):
        """Every finite value still lands, including zero, a negative and the
        largest float there is. The guard is about finiteness only; whether a
        negative timeout should be refused is a per-setting range question,
        out of scope here."""
        got = _cf(monkeypatch, timeout=value).s.timeout
        assert got == expected and isinstance(got, float)


# --- source links ---------------------------------------------------------------

from assurance.config import (  # noqa: E402
    load_sources,
    load_sources_from_ssm,
    merge_sources,
    parse_source_lines,
    sources_path,
)


class TestSourceLines:
    def test_one_link_per_line_without_comments_blanks_or_duplicates(self):
        text = "# policies\n https://a.example/1 \n\nhttps://b.example/2\nhttps://a.example/1\n"
        assert parse_source_lines(text) == ("https://a.example/1", "https://b.example/2")

    def test_empty_text_is_an_empty_list(self):
        assert parse_source_lines("") == ()
        assert parse_source_lines("# only a comment") == ()

    def test_merge_keeps_the_first_of_each_link_in_order(self):
        assert merge_sources(["b", "a"], ("a", "c"), []) == ("b", "a", "c")


class TestLoadSourcesFile:
    def test_reads_a_text_file(self, tmp_path):
        f = tmp_path / "sources.txt"
        f.write_text("# drive\nhttps://drive.example/folder\n")
        assert load_sources(str(f)) == ("https://drive.example/folder",)

    def test_no_path_is_an_empty_list(self):
        assert load_sources(None) == ()

    def test_a_missing_file_is_named(self, tmp_path):
        with pytest.raises(ConfigError, match="not found"):
            load_sources(str(tmp_path / "nope.txt"))


class TestSourcesPath:
    def test_normalizes_whitespace_and_the_trailing_slash(self):
        assert sources_path(" /fn/sources/ ") == "/fn/sources"
        assert sources_path("") == "" and sources_path(None) == ""

    @pytest.mark.parametrize("bad", ["fn/sources", "/", " // "])
    def test_refuses_a_relative_path_and_the_root(self, bad):
        with pytest.raises(ConfigError, match="Parameter Store path"):
            sources_path(bad)


class FakeSsm:
    """get_parameters_by_path over fixed pages; records each call."""

    def __init__(self, *pages):
        self.pages = list(pages)
        self.calls = []

    def get_parameters_by_path(self, **kw):
        self.calls.append(kw)
        page = self.pages[len(self.calls) - 1]
        out = {"Parameters": page}
        if len(self.calls) < len(self.pages):
            out["NextToken"] = f"t{len(self.calls)}"
        return out


def _param(name, value, ptype="String"):
    return {"Name": name, "Type": ptype, "Value": value}


class TestLoadSourcesFromSsm:
    def test_reads_every_parameter_directly_under_the_path_in_name_order(self):
        ssm = FakeSsm(
            [_param("/fn/sources/more", "https://c.example/3")],
            [_param("/fn/sources/links", "https://a.example/1\nhttps://b.example/2")],
        )
        assert load_sources_from_ssm("/fn/sources/", ssm_client=ssm) == (
            "https://a.example/1", "https://b.example/2", "https://c.example/3")
        assert ssm.calls[0] == {"Path": "/fn/sources", "Recursive": False}
        assert ssm.calls[1]["NextToken"] == "t1"

    def test_a_placeholder_parameter_is_an_empty_list(self):
        ssm = FakeSsm([_param("/fn/sources/links", "# one link per line")])
        assert load_sources_from_ssm("/fn/sources", ssm_client=ssm) == ()

    def test_a_string_list_is_split_on_commas(self):
        ssm = FakeSsm([_param("/fn/sources/links", "https://a.example/1,https://b.example/2",
                              "StringList")])
        assert load_sources_from_ssm("/fn/sources", ssm_client=ssm) == (
            "https://a.example/1", "https://b.example/2")

    def test_a_secure_string_is_refused_by_name(self):
        ssm = FakeSsm([_param("/fn/sources/links", "AQICAHh...", "SecureString")])
        with pytest.raises(ConfigError, match="/fn/sources/links"):
            load_sources_from_ssm("/fn/sources", ssm_client=ssm)

    def test_a_relative_path_never_reaches_parameter_store(self):
        ssm = FakeSsm([])
        with pytest.raises(ConfigError):
            load_sources_from_ssm("fn/sources", ssm_client=ssm)
        assert ssm.calls == []
