"""Canonical shadow-event schema and the in-memory raw exchange it is built from.

``RawExchange`` holds real payloads and must never be serialised to disk, logs or
receipts. ``ShadowEvent`` holds only fingerprints and buckets and is the single
persisted representation of captured traffic.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any, Final

from oxidelift.shadow.fingerprint import (
    content_type_class,
    duration_bucket_ns,
    fingerprint,
    size_bucket,
    status_class,
)
from oxidelift.util import stable_digest, utc_now

SCHEMA: Final = "https://oxidelift.dev/schemas/shadow-event/v1"
SOURCES: Final = frozenset({"otel", "har", "ebpf", "manual"})

_NUMERIC_SEGMENT: Final = re.compile(r"^\d+$")
_UUID_SEGMENT: Final = re.compile(
    r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_HEX_SEGMENT: Final = re.compile(r"(?i)^[0-9a-f]{16,}$")
_URLSAFE_TOKEN_SEGMENT: Final = re.compile(r"^[A-Za-z0-9_-]{24,64}$")
_JWT_SEGMENT: Final = re.compile(
    r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$"
)


def _looks_like_opaque_value(segment: str) -> bool:
    """Identify value-like path segments without hiding ordinary route names.

    Static route vocabulary such as ``tokens``, ``mailboxes`` or
    ``password/reset`` is preserved. Long mixed-class URL-safe tokens, JWT-like
    values, e-mail-shaped values and oversized segments are collapsed.
    """
    if "@" in segment or len(segment) > 64 or _JWT_SEGMENT.fullmatch(segment):
        return True
    if _URLSAFE_TOKEN_SEGMENT.fullmatch(segment) is None:
        return False
    classes = sum(
        (
            any(character.islower() for character in segment),
            any(character.isupper() for character in segment),
            any(character.isdigit() for character in segment),
            any(character in "_-" for character in segment),
        )
    )
    # Three character classes are a conservative signal for random URL-safe
    # material. All-uppercase underscore-delimited segments are also treated as
    # opaque so deterministic privacy fixtures and secret-like constants cannot
    # be copied into persisted route names.
    return classes >= 3 or (
        "_" in segment
        and any(character.isupper() for character in segment)
        and not any(character.islower() for character in segment)
    )


def normalize_route(path: str) -> str:
    """Collapse identifier-like path segments so routes group without leaking ids."""
    cleaned = path.split("?", 1)[0].split("#", 1)[0]
    if "://" in cleaned:
        cleaned = "/" + cleaned.split("://", 1)[1].partition("/")[2]
    segments: list[str] = []
    for segment in cleaned.split("/"):
        if not segment:
            continue
        if _NUMERIC_SEGMENT.fullmatch(segment):
            segments.append("{int}")
        elif _UUID_SEGMENT.fullmatch(segment):
            segments.append("{uuid}")
        elif _HEX_SEGMENT.fullmatch(segment):
            segments.append("{hex}")
        elif _looks_like_opaque_value(segment):
            segments.append("{opaque}")
        else:
            segments.append(segment.lower())
    return "/" + "/".join(segments)


def normalize_method(method: str) -> str:
    """Return a known HTTP method in upper case, or ``UNKNOWN``."""
    candidate = method.strip().upper()
    allowed = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"}
    return candidate if candidate in allowed else "UNKNOWN"


@dataclass(frozen=True, slots=True, repr=False)
class RawExchange:
    """A single captured request/response pair. In-memory only, never persisted."""

    method: str
    path: str
    status: int | None = None
    duration_ns: int = -1
    request_body: Any = None
    response_body: Any = None
    request_content_type: str | None = None
    response_content_type: str | None = None
    request_bytes: int = 0
    response_bytes: int = 0

    def __repr__(self) -> str:
        """Redacted repr so payloads cannot leak through logs or tracebacks."""
        return (
            f"RawExchange(method={self.method!r}, path={normalize_route(self.path)!r}, "
            f"status={self.status!r}, bodies=<redacted>)"
        )


@dataclass(frozen=True, slots=True)
class ShadowEvent:
    """The only persisted representation of a captured exchange."""

    id: str
    captured_at: str
    source: str
    route: str
    method: str
    status_class: str
    request_content_type: str
    response_content_type: str
    request_size_bucket: str
    response_size_bucket: str
    duration_bucket: str
    request_fingerprint: str
    response_fingerprint: str
    schema: str = field(default=SCHEMA)

    def group_key(self) -> str:
        """Return the stable identity used for deduplication and clustering."""
        return stable_digest(
            (
                self.source,
                self.route,
                self.method,
                self.status_class,
                self.request_fingerprint,
                self.response_fingerprint,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def exchange_to_event(
    exchange: RawExchange,
    *,
    source: str,
    captured_at: str | None = None,
) -> ShadowEvent:
    """Transform a raw exchange into a value-free, persistable shadow event."""
    if source not in SOURCES:
        raise ValueError(f"unsupported shadow source: {source}")
    route = normalize_route(exchange.path)
    method = normalize_method(exchange.method)
    identity = stable_digest(
        (
            source,
            route,
            method,
            status_class(exchange.status),
            fingerprint(exchange.request_body),
            fingerprint(exchange.response_body),
        )
    )
    return ShadowEvent(
        id=f"ev:{identity[:32]}",
        captured_at=captured_at or utc_now(),
        source=source,
        route=route,
        method=method,
        status_class=status_class(exchange.status),
        request_content_type=content_type_class(exchange.request_content_type),
        response_content_type=content_type_class(exchange.response_content_type),
        request_size_bucket=size_bucket(exchange.request_bytes),
        response_size_bucket=size_bucket(exchange.response_bytes),
        duration_bucket=duration_bucket_ns(exchange.duration_ns),
        request_fingerprint=fingerprint(exchange.request_body),
        response_fingerprint=fingerprint(exchange.response_body),
    )
