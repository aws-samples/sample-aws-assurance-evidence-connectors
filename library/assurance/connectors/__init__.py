"""Connector registry and discovery."""

from __future__ import annotations

import logging
from typing import Any, Mapping

from ..config import ConfigError
from ..core import Connector
from .confluence import ConfluenceConnector
from .gdrive import GoogleDriveConnector
from .jira import JiraConnector
from .localdrive import LocalDriveConnector
from .terraform import TerraformConnector

log = logging.getLogger("assurance")

#: The entry-point group an external connector advertises itself under.
ENTRY_POINT_GROUP = "assurance.connectors"

#: Connectors that ship in this package, by id.
REGISTRY: dict[str, type] = {
    ConfluenceConnector.id: ConfluenceConnector,
    GoogleDriveConnector.id: GoogleDriveConnector,
    JiraConnector.id: JiraConnector,
    LocalDriveConnector.id: LocalDriveConnector,
    TerraformConnector.id: TerraformConnector,
}


def _scan() -> tuple[dict[str, Any], dict[str, list[str]]]:
    """Scan entry points advertising a connector.

    Reads metadata only; nothing is imported. Returns ``(by_id, contested)``.
    Entry points that shadow an in-tree id are dropped here so they cannot be
    reached at all.
    """
    try:
        from importlib.metadata import entry_points
    except ImportError:  # pragma: no cover - Python < 3.8
        return {}, {}

    try:
        eps = entry_points(group=ENTRY_POINT_GROUP)
    except TypeError:  # pragma: no cover - the older keyword-less form
        eps = entry_points().get(ENTRY_POINT_GROUP, [])

    by_id: dict[str, Any] = {}
    contested: dict[str, list[str]] = {}
    for ep in eps:
        where = getattr(ep, "value", "?")
        if ep.name in REGISTRY:
            log.warning(
                "ignoring entry point %r from %s: an in-tree connector already "
                "owns that id", ep.name, where)
            continue
        if ep.name in contested:
            contested[ep.name].append(where)
            continue
        prior = by_id.pop(ep.name, None)
        if prior is not None:
            # Two installed distributions claim one id. Drop it from `by_id`
            # as well as recording it, so a caller that ignores `contested`
            # still cannot resolve it.
            contested[ep.name] = [getattr(prior, "value", "?"), where]
            log.warning(
                "connector id %r is advertised by more than one package: %s",
                ep.name, ", ".join(contested[ep.name]))
            continue
        by_id[ep.name] = ep
    return by_id, contested


def available_ids() -> list[str]:
    """Every connector id usable in this environment, in-tree plus installed.

    Reads metadata only; no third-party code is executed. Contested ids are
    excluded because they are not usable.
    """
    by_id, _ = _scan()
    return sorted(set(REGISTRY) | set(by_id))


def _resolve(cid: str, by_id: Mapping[str, Any],
             contested: Mapping[str, list[str]]) -> type:
    """Resolve one id against one scan, importing only the connector chosen."""
    if cid in REGISTRY:
        return REGISTRY[cid]
    if cid in contested:
        raise ConfigError(
            f"connector {cid!r} is advertised by more than one installed "
            f"package ({', '.join(contested[cid])}); uninstall one, or rename "
            f"the entry point. Refusing to guess which was intended.")
    ep = by_id.get(cid)
    if ep is None:
        raise ConfigError(
            f"unknown connector {cid!r}; available: "
            f"{sorted(set(REGISTRY) | set(by_id))}")
    try:
        return ep.load()
    except Exception as e:  # noqa: BLE001 - name the package, not a stack trace
        raise ConfigError(
            f"connector {cid!r} is advertised by {getattr(ep, 'value', '?')} but "
            f"failed to load: {e}") from e


def load(cid: str) -> type:
    """Resolve one connector id to its class, importing it only now.

    Raises ``ConfigError`` naming what is available.
    """
    return _resolve(cid, *_scan())


def build(connector_config: Mapping[str, Mapping[str, Any]]) -> list[Connector]:
    """Instantiate exactly the connectors that have configuration.

    Uses one scan for the whole call: every id is validated before anything is
    imported, so a typo does not execute a third-party package before failing.
    """
    by_id, contested = _scan()
    ids = list(connector_config)
    # A contested id is recognised (it falls through to `_resolve`, which
    # explains the conflict) but not usable, so it is never offered back as
    # an alternative.
    usable = set(REGISTRY) | set(by_id)
    recognised = usable | set(contested)
    unknown = [c for c in ids if c not in recognised]
    if unknown:
        raise ConfigError(
            f"unknown connector(s) {sorted(unknown)}; "
            f"available: {sorted(usable)}"
        )
    return [
        _resolve(cid, by_id, contested).from_config(connector_config[cid])
        for cid in ids
    ]
