"""Configuration for a bridge run."""

from __future__ import annotations

import dataclasses
import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, get_type_hints

ENVIRONMENT_ARN_PATTERN = re.compile(
    r"^arn:(?P<partition>[a-z0-9-]+):assurance:(?P<region>[a-z0-9-]+):"
    r"(?P<account>\d{12}):environment/(?P<environment_id>[0-9a-fA-F-]{36})$"
)


class ConfigError(ValueError):
    """Raised for a configuration the tool refuses to run with."""


@dataclass(frozen=True)
class Target:
    """Where in Assurance a run reads and writes.

    ``framework`` and ``framework_version`` name the framework whose controls
    comments are read from and assessed. They are empty for a run that only
    collects source links, where AWS Assurance picks the controls itself.
    """

    environment_arn: str
    project: str
    framework: str
    framework_version: str
    account: str
    region: str
    environment_id: str
    endpoint_url: Optional[str] = None

    @classmethod
    def build(
        cls,
        environment_arn: str,
        project: str,
        framework: str = "",
        framework_version: str = "",
        endpoint_url: Optional[str] = None,
    ) -> "Target":
        m = ENVIRONMENT_ARN_PATTERN.match(environment_arn.strip())
        if not m:
            raise ConfigError(
                "environment ARN must look like "
                "arn:aws:assurance:{region}:{account}:environment/{uuid}, got "
                f"{environment_arn!r}"
            )
        if not project or not project.strip():
            raise ConfigError("project is required")
        framework = (framework or "").strip()
        framework_version = (framework_version or "").strip()
        if bool(framework) != bool(framework_version):
            raise ConfigError(
                "framework and framework-version are given together or not at all")
        return cls(
            environment_arn=environment_arn.strip(),
            project=project.strip(),
            framework=framework,
            framework_version=framework_version,
            account=m.group("account"),
            region=m.group("region"),
            environment_id=m.group("environment_id"),
            endpoint_url=endpoint_url,
        )

    @property
    def has_framework(self) -> bool:
        """True when the run can read comments and start assessments."""
        return bool(self.framework and self.framework_version)


def identity_mismatch(target: Target, caller_account: str) -> Optional[str]:
    """Return a refusal message when the caller is not in the target's account.

    The expected account comes from the environment ARN, not a pinned
    constant.
    """
    if caller_account != target.account:
        return (
            f"caller is in account {caller_account} but the environment ARN "
            f"names {target.account}; refusing to run against another "
            "account's environment"
        )
    return None


@dataclass(frozen=True)
class Selection:
    """Which controls a run covers."""

    control_ids: tuple[str, ...] = ()
    control_groups: tuple[str, ...] = ()
    all_controls: bool = False

    @classmethod
    def build(
        cls,
        control_ids: tuple[str, ...] = (),
        control_groups: tuple[str, ...] = (),
        all_controls: bool = False,
    ) -> "Selection":
        modes = [bool(control_ids), bool(control_groups), all_controls]
        if sum(modes) != 1:
            raise ConfigError(
                "choose exactly one of --control-id, --control-group, "
                "--all-controls"
            )
        return cls(tuple(control_ids), tuple(control_groups), all_controls)


@dataclass(frozen=True)
class RunOptions:
    max_workers: int = 8
    assess: bool = True
    dry_run: bool = False

    def __post_init__(self) -> None:
        if not 1 <= self.max_workers <= 32:
            raise ConfigError("max-workers must be between 1 and 32")


#: Source links: documents to collect that no control comment names. A link is
#: a single document, or a folder, page tree, organization or workspace that
#: its connector expands into many. Each document is uploaded with
#: linkMode=AUTO, so AWS Assurance links it to the controls it is relevant to.
#: The list is flat: the connector is found from the link, as for a comment.
Sources = tuple[str, ...]


@dataclass(frozen=True)
class Config:
    target: Target
    #: Control selection for the comment-driven passes (comment mode, sweep).
    #: None when a run collects only source links.
    selection: Optional[Selection] = None
    options: RunOptions = field(default_factory=RunOptions)
    #: Raw per-connector settings, keyed by connector id. Each connector
    #: validates its own slice, so the core never learns provider vocabulary.
    connectors: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    #: Source links. Empty when a run collects only from comments.
    sources: Sources = ()


SECRET_SCHEMES = ("env:", "secretsmanager:")


def resolve_secret(spec: str, *, secrets_client: Any = None) -> str:
    """Resolve a secret reference.

    ``env:NAME`` for local and container use, ``secretsmanager:ARN`` for a
    deployed run. Literal values are rejected so a token cannot end up
    committed in a config file.
    """
    if not spec or not spec.startswith(SECRET_SCHEMES):
        raise ConfigError(
            "secret must be a reference, one of "
            f"{', '.join(s + '…' for s in SECRET_SCHEMES)} — refusing a literal value"
        )

    scheme, _, rest = spec.partition(":")
    if scheme == "env":
        value = os.environ.get(rest)
        if not value:
            raise ConfigError(f"environment variable {rest} is unset or empty")
        return value

    if secrets_client is None:  # lazy import; unused on the env: path
        import boto3

        secrets_client = boto3.client("secretsmanager")
    got = secrets_client.get_secret_value(SecretId=rest)
    value = got.get("SecretString")
    if not value:
        raise ConfigError(f"secret {rest} has no SecretString")
    return value


#: Types this module knows how to check. Fields annotated with anything else
#: (localdrive's `Path` root, an `Optional[...]`) are passed through
#: untouched; the connector's own `from_config` owns those.
_CHECKED_TYPES = (bool, int, float, str)


def _checked_setting(
    connector_id: str, name: str, declared: type, value: Any
) -> Any:
    """Check one setting against its declared type, coercing only where the
    reading is unambiguous."""
    where = f"connector {connector_id!r} setting {name!r}"
    if declared is bool:
        # No coercion: `bool("false")` is True, so accepting a quoted boolean
        # silently gives the operator the opposite of what they wrote.
        if isinstance(value, bool):
            return value
        raise ConfigError(
            f"{where} must be a JSON boolean (true or false, unquoted), "
            f"got {value!r}"
        )
    if declared is str:
        if isinstance(value, str):
            return value
        raise ConfigError(f"{where} must be a string, got {value!r}")
    # Numeric strings are accepted: gdrive/localdrive already take them, so
    # refusing one would break a working config. Booleans are not numbers,
    # and a fractional value for an int field must not truncate silently.
    if not isinstance(value, bool):
        try:
            if declared is int:
                if isinstance(value, float) and not value.is_integer():
                    raise ValueError("not a whole number")
                return int(value)
            result = float(value)
            # `float()` and `json.loads` both accept "nan"/"inf", and neither
            # is usable here: an infinite timeout hangs the connector, and a
            # NaN threshold compares false against everything. The int branch
            # needs no equivalent: `int("nan")` raises, and a float nan/inf
            # is already refused above for not being a whole number.
            if not math.isfinite(result):
                raise ValueError("not a finite number")
            return result
        except (TypeError, ValueError):
            pass
    raise ConfigError(f"{where} must be a number, got {value!r}")


def connector_settings(
    connector_id: str,
    cfg: Mapping[str, Any],
    *,
    spec: type,
    consumed: Iterable[str] = (),
    reserved: Iterable[str] = (),
) -> dict[str, Any]:
    """Validate and type-coerce the optional settings for one connector.

    Rejects unknown keys and wrong-typed values with a `ConfigError` naming the
    connector and the setting. `spec` is the connector's frozen settings
    dataclass, so the set of known settings cannot drift from the fields that
    exist. `consumed` names the keys `from_config` handled itself.

    `reserved` names fields that `from_config` fills explicitly under a
    different name than the config key it reads (gdrive's `key_json`, built
    from `key`). The known-key set is field names, so without this such a
    field would pass validation, come back in the returned dict, and collide
    with the explicit argument as a bare `TypeError`. Name a field here if
    your config key differs from the field it fills.

    Only keys actually present in `cfg` are returned; synthesising a value for
    an absent key would overwrite the dataclass default.
    """
    # get_type_hints, not `dataclasses.field.type`: with `from __future__
    # import annotations` the latter is the string 'float', which matches no
    # type and would disable all coercion.
    declared_types = get_type_hints(spec)
    known = {f.name for f in dataclasses.fields(spec)}
    consumed = set(consumed)
    unknown = set(cfg) - known - consumed
    if unknown:
        raise ConfigError(
            f"connector {connector_id!r} got unknown settings: {sorted(unknown)}"
        )
    clash = sorted(set(cfg) & set(reserved))
    if clash:
        raise ConfigError(
            f"connector {connector_id!r} got settings it derives itself, not "
            f"from config: {clash}"
        )
    out: dict[str, Any] = {}
    for name in known:
        if name in consumed or name not in cfg:
            continue
        declared = declared_types.get(name)
        out[name] = (
            _checked_setting(connector_id, name, declared, cfg[name])
            if declared in _CHECKED_TYPES
            else cfg[name]
        )
    return out


def load_connectors(path: Optional[str]) -> dict[str, Mapping[str, Any]]:
    """Load per-connector settings from a JSON file.

    Shape: ``{"connectors": {"<id>": {...}}}``. No path means no connectors
    are configured, which the CLI reports as an error.
    """
    if not path:
        return {}
    p = Path(path).expanduser()
    if not p.is_file():
        raise ConfigError(f"connector config not found: {p}")
    try:
        raw = json.loads(p.read_text())
    except json.JSONDecodeError as e:
        raise ConfigError(f"connector config {p} is not valid JSON: {e}") from e
    if not isinstance(raw, dict):
        raise ConfigError(f"connector config {p} must be a JSON object")

    connectors = raw.get("connectors", raw)
    if not isinstance(connectors, dict) or not connectors:
        raise ConfigError(f"connector config {p} declares no connectors")
    for cid, cfg in connectors.items():
        if not isinstance(cfg, dict):
            raise ConfigError(f"connector {cid!r} settings must be an object")
    return connectors


def parse_source_lines(text: str) -> tuple[str, ...]:
    """One link per line. Blank lines and lines starting with ``#`` are
    ignored, and duplicates are dropped, keeping the first."""
    return merge_sources((text or "").splitlines())


def merge_sources(*lists: Iterable[str]) -> tuple[str, ...]:
    """Every link of ``lists`` in order, de-duplicated. Blank entries and
    entries starting with ``#`` are dropped."""
    seen: dict[str, None] = {}
    for links in lists:
        for link in links:
            link = (link or "").strip()
            if link and not link.startswith("#"):
                seen.setdefault(link, None)
    return tuple(seen)


def load_sources(path: Optional[str]) -> tuple[str, ...]:
    """Source links from a text file: one link per line, ``#`` for comments.
    It is the format of the Parameter Store value, so a list can be copied
    between the two."""
    if not path:
        return ()
    p = Path(path).expanduser()
    if not p.is_file():
        raise ConfigError(f"source list not found: {p}")
    try:
        return parse_source_lines(p.read_text())
    except UnicodeDecodeError as e:
        raise ConfigError(f"source list {p} is not a text file: {e}") from e


def sources_path(value: Optional[str]) -> str:
    """A Parameter Store path for source lists, normalized. Empty stays empty.

    The path must be absolute and must not be the root: reading ``/`` would
    treat every top-level parameter of the account as a source list."""
    path = (value or "").strip().rstrip("/")
    if not (value or "").strip():
        return ""
    if not path.startswith("/") or path == "":
        raise ConfigError(
            f"source list path {value!r} must be a Parameter Store path such as "
            "/assurance-evidence-import/sources")
    return path


def _parameter_text(param: dict) -> str:
    """The links in one SSM parameter. A SecureString comes back as ciphertext
    without decryption, so it is refused by name rather than read as links."""
    ptype = param.get("Type", "String")
    value = param.get("Value", "")
    if ptype == "String":
        return value
    if ptype == "StringList":  # comma-separated on the service side
        return value.replace(",", "\n")
    raise ConfigError(f"parameter {param.get('Name')!r} is {ptype}; a source list "
                      "must be String or StringList")


def load_sources_from_ssm(path: str, *, ssm_client: Any = None) -> tuple[str, ...]:
    """Source links from SSM Parameter Store: every String (or StringList)
    parameter directly under ``path``, one link per line, read in name order.

    A deployment keeps its list in one parameter. A list that outgrows one
    parameter (4 KB in the standard tier) continues in a second parameter
    under the same path. Parameters deeper than one level are not read.
    """
    path = sources_path(path)
    if not path:
        return ()
    if ssm_client is None:
        import boto3

        ssm_client = boto3.client("ssm")
    prefix = path + "/"
    found: dict[str, tuple[str, ...]] = {}
    token: Optional[str] = None
    while True:
        kw: dict[str, Any] = {"Path": path, "Recursive": False}
        if token:
            kw["NextToken"] = token
        r = ssm_client.get_parameters_by_path(**kw)
        for param in r.get("Parameters", []):
            leaf = param["Name"][len(prefix):]
            if leaf and "/" not in leaf:
                found[leaf] = parse_source_lines(_parameter_text(param))
        token = r.get("NextToken")
        if not token:
            return merge_sources(*(found[name] for name in sorted(found)))
