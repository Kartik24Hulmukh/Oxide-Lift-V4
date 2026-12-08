"""Privacy-preserving structural fingerprints for shadow traffic.

A fingerprint describes the *shape* of a payload: types, nesting, field names
and bucketed sizes. It never contains a raw value, so a fingerprint can be
persisted, signed and compared without exposing customer data.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

from oxidelift.util import canonical_json, sha256_bytes

_SENSITIVE_NAME: Final = re.compile(
    r"(?i)(auth|credential|secret|token|password|passwd|cookie|session"
    r"|api[_-]?key|private[_-]?key|signature|e?mail|phone|mobile|address"
    r"|street|zip|postcode|postal|ssn|aadhaar|pan[_-]?number|card|cvv|iban"
    r"|account|surname|full[_-]?name|first[_-]?name|last[_-]?name|given[_-]?name"
    r"|family[_-]?name|dob|birth|latitude|longitude|geo|ip[_-]?addr)"
)
_VALUE_LIKE_KEY: Final = re.compile(r"(?i)^(\d+|[0-9a-f][0-9a-f-]{15,}|[^@\s]+@[^@\s]+)$")
_BUCKET: Final = re.compile(r"^(0|<=\d+)$")
_DURATION_BUCKET: Final = re.compile(r"^(unknown|<=\d+us)$")

MAX_DEPTH: Final = 12
MAX_FIELDS: Final = 128
MAX_SAMPLED_ITEMS: Final = 32

_ALLOWED_NODE_KEYS: Final = frozenset({"t", "fields", "item_types", "len_bucket", "sensitive"})
_ALLOWED_NODE_TYPES: Final = frozenset(
    {
        "object",
        "array",
        "string",
        "int",
        "float",
        "bool",
        "null",
        "bytes",
        "truncated",
        "unknown",
    }
)


def is_sensitive_name(name: str) -> bool:
    """Return True when a field or header name suggests personal or secret data."""
    return _SENSITIVE_NAME.search(name) is not None


def size_bucket(size: int) -> str:
    """Return a power-of-two upper bound so exact sizes never leak."""
    if size <= 0:
        return "0"
    upper = 1
    while upper < size:
        upper <<= 1
    return f"<={upper}"


def duration_bucket_ns(duration_ns: int) -> str:
    """Bucket a nanosecond duration into a power-of-two microsecond bound."""
    if duration_ns < 0:
        return "unknown"
    micros = duration_ns // 1000
    if micros <= 0:
        return "<=1us"
    upper = 1
    while upper < micros:
        upper <<= 1
    return f"<={upper}us"


def status_class(status: int | None) -> str:
    """Return the HTTP status family, or a non-committal label."""
    if status is None:
        return "unknown"
    if 100 <= status <= 599:
        return f"{status // 100}xx"
    return "invalid"


def content_type_class(content_type: str | None) -> str:
    """Collapse a media type into a coarse, non-identifying class."""
    if not content_type:
        return "unknown"
    base = content_type.split(";", 1)[0].strip().lower()
    if not base:
        return "unknown"
    if base == "application/json" or base.endswith("+json"):
        return "json"
    if base in {"application/x-www-form-urlencoded", "multipart/form-data"}:
        return "form"
    if base.startswith("text/"):
        return "text"
    if base.startswith("application/"):
        return "binary"
    return "other"


def _scalar_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "string"
    return "unknown"


def _normalize_key(key: str) -> str:
    """Hash map keys that are really values, such as user ids or e-mail keys."""
    if len(key) > 64 or _VALUE_LIKE_KEY.fullmatch(key):
        return "#" + sha256_bytes(key.encode("utf-8"))[:16]
    return key


def structure(value: Any, *, depth: int = 0, sensitive: bool = False) -> dict[str, Any]:
    """Return a value-free structural description of ``value``."""
    if depth > MAX_DEPTH:
        return {"t": "truncated"}
    if isinstance(value, Mapping):
        fields: dict[str, Any] = {}
        items = sorted(((str(key), item) for key, item in value.items()), key=lambda p: p[0])
        for index, (key, item) in enumerate(items):
            if index >= MAX_FIELDS:
                fields["__truncated__"] = {"t": "truncated"}
                break
            fields[_normalize_key(key)] = structure(
                item,
                depth=depth + 1,
                sensitive=sensitive or is_sensitive_name(key),
            )
        return {"t": "object", "fields": fields}
    if isinstance(value, bytes | bytearray):
        node: dict[str, Any] = {"t": "bytes"}
        if sensitive:
            node["sensitive"] = True
        else:
            node["len_bucket"] = size_bucket(len(value))
        return node
    if isinstance(value, Sequence) and not isinstance(value, str):
        sampled: list[dict[str, Any]] = []
        for item in list(value)[:MAX_SAMPLED_ITEMS]:
            described = structure(item, depth=depth + 1, sensitive=sensitive)
            if described not in sampled:
                sampled.append(described)
        return {
            "t": "array",
            "len_bucket": size_bucket(len(value)),
            "item_types": sampled,
        }
    kind = _scalar_type(value)
    scalar: dict[str, Any] = {"t": kind}
    if sensitive:
        scalar["sensitive"] = True
        return scalar
    if kind == "string" and isinstance(value, str):
        scalar["len_bucket"] = size_bucket(len(value))
    return scalar


def fingerprint(value: Any) -> str:
    """Return a stable ``sha256:`` fingerprint over the structure of ``value``."""
    return "sha256:" + sha256_bytes(canonical_json(structure(value)).encode("ascii"))


def structure_is_value_free(node: Any) -> bool:
    """Return True when ``node`` contains only shape metadata, never raw values."""
    if not isinstance(node, dict) or not set(node).issubset(_ALLOWED_NODE_KEYS):
        return False
    kind = node.get("t")
    if kind not in _ALLOWED_NODE_TYPES:
        return False
    if "sensitive" in node and node["sensitive"] is not True:
        return False
    bucket = node.get("len_bucket")
    if bucket is not None and (not isinstance(bucket, str) or _BUCKET.fullmatch(bucket) is None):
        return False
    fields = node.get("fields")
    if fields is not None:
        if kind != "object" or not isinstance(fields, dict):
            return False
        if not all(
            isinstance(key, str) and structure_is_value_free(child)
            for key, child in fields.items()
        ):
            return False
    item_types = node.get("item_types")
    if item_types is not None:
        if kind != "array" or not isinstance(item_types, list):
            return False
        if not all(structure_is_value_free(child) for child in item_types):
            return False
    return True


def is_bucket(value: str) -> bool:
    """Return True for a size bucket produced by :func:`size_bucket`."""
    return _BUCKET.fullmatch(value) is not None


def is_duration_bucket(value: str) -> bool:
    """Return True for a bucket produced by :func:`duration_bucket_ns`."""
    return _DURATION_BUCKET.fullmatch(value) is not None
