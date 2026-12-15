"""Local directory connector for offline testing."""

from __future__ import annotations

import hashlib
import pathlib
import urllib.parse
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from ..config import ConfigError, connector_settings
from ..core import (
    MAX_EVIDENCE_BYTES,
    MAX_TITLE_LENGTH,
    Document,
    SkipReason,
    sanitize_title,
    stable_title,
)

#: The host this connector claims.
HOST = "local.drive"

#: Extension -> (mime, evidence extension). Only formats the service accepts.
_TYPES = {
    "pdf": "application/pdf",
    "txt": "text/plain",
    "md": "text/markdown",
    "csv": "text/csv",
    "html": "text/html",
    "json": "application/json",
    "xml": "application/xml",
    "yaml": "application/x-yaml",
    "yml": "application/x-yaml",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "doc": "application/msword",
    "xls": "application/vnd.ms-excel",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
}


@dataclass(frozen=True)
class LocalDriveSettings:
    root: pathlib.Path
    max_files_per_link: int = 25

    def __post_init__(self) -> None:
        """Resolve the root, so containment holds for every construction path.

        `fetch` enforces the share boundary by resolving the target and
        requiring it to sit under this root. The comparison is only sound if
        the root is resolved too; an unresolved root makes every in-scope
        file look like an escape attempt (on macOS the temp directory is
        reached through `/var -> /private/var`, so a root from `tempfile`
        rejects its own contents).

        Resolution lives here rather than in `from_config` so it cannot be
        skipped by a caller that builds settings directly.
        """
        object.__setattr__(
            self, "root", pathlib.Path(self.root).expanduser().resolve())


class LocalDriveConnector:
    """Resolves `https://local.drive/<name>` links to files under one root."""

    id = "localdrive"

    def __init__(self, settings: LocalDriveSettings) -> None:
        self.s = settings

    # -- construction --------------------------------------------------------

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> "LocalDriveConnector":
        raw = cfg.get("root")
        if not raw:
            raise ConfigError(
                "connector 'localdrive' needs root (a directory standing in for "
                "the shared folder)")
        # connector_settings validates the remaining keys so a bare
        # ValueError from `int("lots")` does not reach the caller as a
        # traceback.
        extra = connector_settings("localdrive", cfg,
                                   spec=LocalDriveSettings, consumed=("root",))
        # Resolution happens in LocalDriveSettings.__post_init__, not here.
        settings = LocalDriveSettings(
            root=pathlib.Path(str(raw)),
            **extra,
        )
        if not settings.root.is_dir():
            raise ConfigError(
                f"connector 'localdrive' root is not a directory: {settings.root}")
        return cls(settings)

    def visible(self) -> list[pathlib.Path]:
        """Every readable file in scope; the analogue of a Drive file listing."""
        out = [p for p in sorted(self.s.root.iterdir())
               if p.is_file() and not p.name.startswith(".")
               and p.suffix.lower().lstrip(".") in _TYPES]
        return out[: self.s.max_files_per_link]

    def url_for(self, path: pathlib.Path) -> str:
        return f"https://{HOST}/{urllib.parse.quote(path.name)}"

    # -- protocol ------------------------------------------------------------

    def matches(self, url: str) -> bool:
        return urllib.parse.urlsplit(url).netloc.lower() == HOST

    def fetch(self, url: str) -> Iterable[Document]:
        """Yield one document for the link. Never raises."""
        name = urllib.parse.unquote(
            urllib.parse.urlsplit(url).path.lstrip("/")).strip()
        if not name:
            yield self._skip(url, SkipReason.UNSUPPORTED_LINK,
                             "no filename in the link")
            return

        # Resolve and confine to the root. The root is the share boundary, so
        # a traversal attempt is treated as out-of-scope, not as an error.
        #
        # Both sides must be resolved: the target here, the root by
        # LocalDriveSettings.__post_init__.
        #
        # `relative_to` rather than a string `startswith`: `startswith`
        # without a trailing separator lets `/rootless` pass as inside
        # `/root`.
        #
        # Symlinks are followed so that a symlink pointing out of the shared
        # folder is refused; the folder is the grant, the same way a Drive
        # shortcut to an unshared file does not confer access.
        try:
            target = (self.s.root / name).resolve()
            target.relative_to(self.s.root)
        except (ValueError, OSError):
            yield self._skip(name, SkipReason.NOT_FOUND_OR_NO_ACCESS,
                             "resolves outside the shared folder")
            return

        if not target.is_file():
            yield self._skip(
                name, SkipReason.NOT_FOUND_OR_NO_ACCESS,
                "no such file in the shared folder -- absent and out-of-scope "
                "are indistinguishable from here, as with a Drive 404")
            return

        ext = target.suffix.lower().lstrip(".")
        mime = _TYPES.get(ext)
        if not mime:
            yield self._skip(name, SkipReason.DISALLOWED_TYPE,
                             f".{ext} is not an accepted evidence format")
            return

        try:
            size = target.stat().st_size
        except OSError as e:  # noqa: BLE001
            yield self._skip(name, SkipReason.FETCH_FAILED, str(e)[:200])
            return
        if size > MAX_EVIDENCE_BYTES:
            yield self._skip(name, SkipReason.TOO_LARGE, f"{size} bytes")
            return

        try:
            data = target.read_bytes()
        except OSError as e:  # noqa: BLE001
            yield self._skip(name, SkipReason.FETCH_FAILED, str(e)[:200])
            return
        if not data:
            yield self._skip(name, SkipReason.NO_CONTENT)
            return

        version = hashlib.sha256(data).hexdigest()[:12]
        # The resolved path identifies the evidence item, so the title stays
        # put across edits; the content hash travels as the marker.
        key = f"localdrive:{target}"
        yield Document(
            name=stable_title(target.stem, ext, key),
            mime=mime,
            content=data,
            key=key,
            marker=version,
            legacy_name=self._title(target.stem, ext, version),
            provenance={
                "source": "localdrive",
                "path": str(target.relative_to(self.s.root)),
                "sourceMime": mime,
                "version": version,
                "versionKey": "sha256",
                "bytes": len(data),
            },
        )

    # -- internals -----------------------------------------------------------

    @staticmethod
    def _title(raw: str, ext: str, version: str) -> str:
        """Compose the earlier version-suffixed title, bounding the stem before truncation.

        Kept only to produce ``Document.legacy_name``, the title a document
        had before titles became stable (``stable_title``), so the bridge can
        move its control links once. New evidence is never titled with it.

        `sanitize_title` truncates from the end, so appending the version
        after truncation would let two versions of a long-named file collapse
        to one evidence id. Same rule as the Drive connector.
        """
        suffix = f"-v{version}"
        budget = MAX_TITLE_LENGTH - len(suffix) - len(ext) - 1
        stem = raw[:budget] if budget > 0 else raw[:1]
        return sanitize_title(f"{stem}{suffix}", ext)

    @staticmethod
    def _skip(name: str, reason: SkipReason, detail: str = "") -> Document:
        return Document(
            name=name or "(unnamed)",
            mime="application/octet-stream",
            skip=reason,
            provenance={"source": "localdrive", "detail": detail} if detail
            else {"source": "localdrive"},
        )
