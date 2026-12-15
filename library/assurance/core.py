"""Core types shared by the bridge and connectors."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Optional, Protocol

# --- service contract mirrors ----------------------------------------------

#: The service caps evidence content at 10 MiB.
MAX_EVIDENCE_BYTES = 10 * 1024 * 1024

#: The service caps evidence titles at 255 characters.
MAX_TITLE_LENGTH = 255

#: The name pattern the service enforces on evidence titles.
EVIDENCE_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._\-]*$")

#: The file extensions the service accepts. Anything else is rejected
#: server-side, so reject locally instead.
ALLOWED_EXTENSIONS = frozenset(
    {
        "pdf", "png", "jpg", "jpeg", "gif", "doc", "docx", "xls", "xlsx",
        "csv", "txt", "json", "tf", "hcl", "md", "yaml", "yml", "xml", "html",
    }
)

#: The service accepts at most 100 comment keys per batch.
MAX_BATCH_COMMENT_KEYS = 100


class LinkMode(str, Enum):
    """The PutEvidence ``linkMode``.

    The bridge sends ``AUTO`` for source-list uploads, so AWS Assurance
    analyzes the content and links the controls it is relevant to. A link does
    not mean the control is met; an assessment decides that. Comment-driven
    uploads name the control explicitly with ``controlReferences`` and leave
    ``linkMode`` unset. ``DISABLED`` means no control links can be applied.
    """

    AUTO = "AUTO"
    MANUAL = "MANUAL"
    DISABLED = "DISABLED"


class SkipReason(str, Enum):
    """Why a candidate did not become evidence.

    The values are customer-facing, so each names a cause the customer can
    act on rather than an internal condition.
    """

    NO_LINK_IN_COMMENT = "comment contained no recognisable document link"
    UNSUPPORTED_LINK = "no configured connector recognises this link"
    NOT_FOUND_OR_NO_ACCESS = (
        "document not found, or not visible to the connector's account"
    )
    UNFILLED_TEMPLATE = "document is an unfilled template, not authored content"
    NO_CONTENT = "document rendered with no extractable text"
    TOO_LARGE = "document exceeds the evidence size limit"
    DISALLOWED_TYPE = "document type is not an accepted evidence format"
    FETCH_FAILED = "document could not be retrieved"


@dataclass(frozen=True)
class ControlRef:
    """Identifies a control. Maps 1:1 onto the service's ControlReference."""

    framework: str
    framework_version: str
    control_id: str

    def as_api(self) -> dict[str, str]:
        return {
            "framework": self.framework,
            "frameworkVersion": self.framework_version,
            "controlId": self.control_id,
        }


@dataclass(frozen=True)
class Document:
    """One candidate evidence item produced by a connector.

    Exactly one of ``content`` or ``reference`` is set on an accepted document:
    ``content`` when the connector read the bytes itself, ``reference`` when the
    service can resolve the URI (for example, s3://).
    A document carrying ``skip`` is a rejection and carries neither.
    """

    name: str
    mime: str
    provenance: Mapping[str, Any] = field(default_factory=dict)
    content: Optional[bytes] = None
    reference: Optional[str] = None
    skip: Optional[SkipReason] = None
    #: Optional connector-specific context accompanying a ``skip``.
    #: The ``SkipReason`` names the category (shared across connectors); this names
    #: e.g. "Dependabot alerts disabled, or token lacks 'Dependabot alerts: read'". Ignored on an accepted document.
    note: Optional[str] = None
    #: The source's own identity for this document, stable across versions
    #: and renames (e.g. ``gdrive:<file id>``). ``name`` is built from it
    #: with ``stable_title``, so one document keeps one evidence id.
    key: Optional[str] = None
    #: The source's version of this document (a content hash, revision id
    #: or version number). The bridge stores it on the evidence and uploads a
    #: new version only when it changes.
    marker: Optional[str] = None
    #: The title this document had under the earlier version-in-title scheme,
    #: for the same ``marker``. The bridge moves that item's control links
    #: to the stable item once, then stops using it.
    legacy_name: Optional[str] = None

    def __post_init__(self) -> None:
        if self.skip is None:
            if (self.content is None) == (self.reference is None):
                raise ValueError(
                    f"{self.name}: an accepted document needs exactly one of "
                    "content or reference"
                )
        elif self.content is not None or self.reference is not None:
            raise ValueError(
                f"{self.name}: a rejected document must not carry content or "
                "a reference"
            )

    @property
    def accepted(self) -> bool:
        return self.skip is None


class Connector(Protocol):
    """A source of documents.

    Implementations own their own configuration, auth and fan-out. The bridge
    only asks: is this link yours, what would it upload as, and what documents
    does it yield. Provider-specific concerns (URL shapes, tree walking,
    attachments, emptiness heuristics) belong behind ``fetch``.
    """

    id: str

    @classmethod
    def from_config(cls, cfg: Mapping[str, Any]) -> "Connector":
        """Build from this connector's slice of the connector config."""
        ...

    def matches(self, url: str) -> bool:
        """True when this connector can resolve ``url``."""
        ...

    def fetch(self, url: str) -> Iterable[Document]:
        """Yield documents for ``url``, including rejections (``skip`` set).

        One link may yield many documents (a page tree, attachments). Must
        not raise for an unreachable or unreadable document; yield a skip
        instead. Accepted documents carry ``key`` and ``marker``.
        """
        ...

    # Optional:
    #
    #     def probe(self, url: str) -> Optional[list[Probe]]:
    #
    # The title and marker of every document ``url`` would yield, from
    # metadata only. None means the connector cannot tell without fetching;
    # the bridge then fetches and compares markers before uploading.


@dataclass(frozen=True)
class Probe:
    """What a link would upload as, read from metadata only: the stable
    evidence title and the source's current version marker."""

    title: str
    marker: str
    #: The document's title under the earlier version-in-title scheme, so the
    #: bridge can retire that item's links without fetching.
    legacy: Optional[str] = None


#: Length of the key digest in a stable title.
_KEY_DIGEST = 8


def stable_title(raw: str, extension: str, key: str) -> str:
    """Evidence title that stays the same across versions of one document.

    The title must not carry the version, or each version would become a new
    item. It ends with a short digest of the source's own identity, which
    keeps two documents with the same name apart. The bridge derives the
    evidence id from that digest alone (``evidence_id_for``), so a renamed
    document keeps its evidence item and only its title changes. The stem is
    bounded before the digest is added, so truncation never cuts the digest.
    """
    if not key:
        raise ValueError("stable_title needs the source's key")
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:_KEY_DIGEST]
    ext = extension.lower().lstrip(".")
    if raw.lower().endswith(f".{ext}"):
        raw = raw[: -len(ext) - 1]  # "Policy.pdf" names the stem "Policy"
    suffix = f"-{digest}"
    room = MAX_TITLE_LENGTH - len(suffix) - len(extension.lstrip(".")) - 1
    stem = sanitize_title(raw, extension).rsplit(".", 1)[0][:room].rstrip("-._")
    return sanitize_title(f"{stem}{suffix}", extension)


_DIGEST_SUFFIX = re.compile(r"-([0-9a-f]{%d})\.([A-Za-z0-9]+)$" % _KEY_DIGEST)


def key_title(title: str) -> str:
    """The name-free title an item is created under: ``doc-<digest>.<ext>``
    for a ``stable_title``. A title without the digest is returned as is."""
    m = _DIGEST_SUFFIX.search(title)
    return f"doc-{m.group(1)}.{m.group(2).lower()}" if m else title


def evidence_id_for(title: str) -> str:
    """The evidence id of the document a ``stable_title`` names. It depends
    only on the source's identity, never on the readable name."""
    return f"assurance://{key_title(title)}"


def sanitize_title(raw: str, extension: str) -> str:
    """Build an evidence title the service will accept.

    The service derives ``assurance://{title}`` as the evidence id, so the
    title is also the idempotency key: the same document at the same version
    must produce the same title.

    Truncation cuts from the end of the stem. A caller embedding a version
    suffix (``{title}-v{n}``) must bound the title before composing, or two
    versions of a long-named document truncate to the same evidence id and
    their content is mixed under one title.
    """
    ext = extension.lower().lstrip(".")
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"extension {ext!r} is not an accepted evidence type")

    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", raw).strip("-._")
    stem = re.sub(r"-{2,}", "-", stem)
    if not stem or not stem[0].isalnum():
        stem = f"doc-{stem}".strip("-")

    suffix = f".{ext}"
    stem = stem[: MAX_TITLE_LENGTH - len(suffix)]
    title = f"{stem}{suffix}"

    if not EVIDENCE_NAME_PATTERN.match(title):  # pragma: no cover - defensive
        raise ValueError(f"could not build an acceptable title from {raw!r}")
    return title
