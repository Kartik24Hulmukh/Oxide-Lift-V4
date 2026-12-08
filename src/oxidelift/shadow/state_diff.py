"""Privacy-preserving row-level state diffing for Phase 2 replay.

The module compares bounded before/after table snapshots without persisting row
values or primary keys. Row identities and transient row-body comparisons use a
caller-supplied 32-byte HMAC key. The key is never written to evidence, and the
run, table, and identity-column scope is included in every digest so identifiers
cannot be correlated across runs or tables.

Privacy key handling (see ``docs/STATE_DIFF.md`` for the full contract):

* Generate the key with a cryptographic random source (``secrets.token_bytes``
  or equivalent CSPRNG). It must be exactly 32 bytes.
* Use one key per run. Do not reuse a key across runs or tables.
* The key is coordinator-only. It must never be persisted to disk, logged,
  committed, placed in the environment of the candidate process, or included
  in evidence. Nothing in this module reads or writes the key apart from the
  HMAC construction performed in-process.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from oxidelift.shadow.fingerprint import (
    MAX_SAMPLED_ITEMS,
    is_bucket,
    size_bucket,
    structure,
    structure_is_value_free,
)
from oxidelift.signing import verify_document, write_signed
from oxidelift.util import canonical_json, utc_now

SCHEMA: Final = "https://oxidelift.dev/schemas/shadow-state-diff/v1"
IDENTITY_PROTECTION: Final = "hmac-sha256/run-scoped"

_IDENTITY_DOMAIN: Final = b"oxidelift/shadow-state-diff/v1/row-identity\x00"
_BODY_DOMAIN: Final = b"oxidelift/shadow-state-diff/v1/row-body\x00"
_PRIVACY_KEY_BYTES: Final = 32
_MAX_VALUE_DEPTH: Final = 12
_MAX_IDENTITY_COMPONENT_BYTES: Final = 4096

MAX_TABLES: Final = 64
MAX_ROWS_PER_TABLE: Final = 100_000
MAX_IDENTITY_COLUMNS: Final = 8
MAX_COLUMNS: Final = 512
MAX_TABLE_BYTES: Final = 64 * 1024 * 1024
MAX_CHANGED_IDENTITIES: Final = 10_000
_STRUCTURE_SAMPLE_LIMIT: Final = MAX_SAMPLED_ITEMS

_TABLE_NAME: Final = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?"
)
_COLUMN_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")
_DIGEST: Final = re.compile(r"[0-9a-f]{64}")
_TIMESTAMP: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")

_CHANGE_CLASSES: Final = frozenset({"added", "deleted", "modified"})
_DOCUMENT_FIELDS: Final = frozenset(
    {
        "$schema",
        "created_at",
        "disposition",
        "identity_protection",
        "run_id",
        "tables",
        "totals",
        "signature",
    }
)
_TABLE_FIELDS: Final = frozenset(
    {
        "table",
        "identity_columns",
        "before_count_bucket",
        "after_count_bucket",
        "added_bucket",
        "deleted_bucket",
        "modified_bucket",
        "unchanged_bucket",
        "changed_identities",
        "structure_before",
        "structure_after",
        "structure_changed",
    }
)
_TOTAL_FIELDS: Final = frozenset(
    {"tables", "added_bucket", "deleted_bucket", "modified_bucket", "unchanged_bucket"}
)
_CHANGED_IDENTITY_FIELDS: Final = frozenset({"identity", "change"})


class StateDiffError(ValueError):
    """Raised when state-diff input violates a privacy or resource invariant."""


@dataclass(frozen=True, slots=True)
class StateDiffLimits:
    """Explicit hard-bounded limits for one state comparison."""

    max_tables: int = MAX_TABLES
    max_rows_per_table: int = MAX_ROWS_PER_TABLE
    max_identity_columns: int = MAX_IDENTITY_COLUMNS
    max_columns: int = MAX_COLUMNS
    max_table_bytes: int = MAX_TABLE_BYTES
    max_changed_identities: int = MAX_CHANGED_IDENTITIES

    def __post_init__(self) -> None:
        ceilings = {
            "max_tables": MAX_TABLES,
            "max_rows_per_table": MAX_ROWS_PER_TABLE,
            "max_identity_columns": MAX_IDENTITY_COLUMNS,
            "max_columns": MAX_COLUMNS,
            "max_table_bytes": MAX_TABLE_BYTES,
            "max_changed_identities": MAX_CHANGED_IDENTITIES,
        }
        for name, ceiling in ceilings.items():
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise StateDiffError(f"{name} must be a positive integer")
            if value > ceiling:
                raise StateDiffError(f"{name} exceeds the hard policy ceiling")


def _validate_digest(value: str, *, field: str) -> str:
    if _DIGEST.fullmatch(value) is None:
        raise StateDiffError(f"{field} must be a 64-character lowercase SHA-256 digest")
    return value


def _privacy_key(value: bytes | bytearray | memoryview) -> bytes:
    key = bytes(value)
    if len(key) != _PRIVACY_KEY_BYTES:
        raise StateDiffError("privacy key must contain exactly 32 bytes")
    return key


def _framed(parts: Iterable[bytes]) -> bytes:
    output = bytearray()
    for part in parts:
        output.extend(len(part).to_bytes(8, "big"))
        output.extend(part)
    return bytes(output)


def _hmac_hex(key: bytes, domain: bytes, parts: Iterable[bytes]) -> str:
    return hmac.new(key, domain + _framed(parts), hashlib.sha256).hexdigest()


def _normalise_value(value: Any, *, depth: int = 0) -> object:
    """Build a deterministic typed representation used only inside an HMAC.

    Raw values are never returned by a public API or included in evidence. Type
    tags prevent collisions such as integer ``1`` versus string ``"1"``.
    """
    if depth > _MAX_VALUE_DEPTH:
        raise StateDiffError("row value exceeds the nesting-depth budget")
    if value is None:
        return {"t": "null"}
    if isinstance(value, bool):
        return {"t": "bool", "v": value}
    if isinstance(value, int):
        return {"t": "int", "v": str(value)}
    if isinstance(value, float):
        if not math.isfinite(value):
            raise StateDiffError("non-finite floating-point values are not supported")
        return {"t": "float", "v": value.hex()}
    if isinstance(value, str):
        return {"t": "string", "v": value}
    if isinstance(value, bytes | bytearray | memoryview):
        return {"t": "bytes", "v": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, Mapping):
        # Validate every key before sorting; sorting mixed key types would
        # otherwise raise an uncontrolled TypeError instead of StateDiffError.
        keys = list(value)
        if any(not isinstance(key, str) for key in keys):
            raise StateDiffError("nested mapping keys must be strings")
        entries = [
            {"k": key, "v": _normalise_value(value[key], depth=depth + 1)}
            for key in sorted(keys)
        ]
        return {"t": "object", "v": entries}
    if isinstance(value, Sequence):
        return {
            "t": "array",
            "v": [_normalise_value(item, depth=depth + 1) for item in value],
        }
    raise StateDiffError(f"unsupported row value type: {type(value).__name__}")


def _encoded_value(value: Any) -> bytes:
    return canonical_json(_normalise_value(value)).encode("ascii")


def _validate_identity_columns(identity_columns: Iterable[str]) -> tuple[str, ...]:
    columns = tuple(identity_columns)
    if not columns:
        raise StateDiffError("a stable identity requires at least one column")
    if len(columns) > MAX_IDENTITY_COLUMNS:
        raise StateDiffError("too many identity columns")
    if len(set(columns)) != len(columns):
        raise StateDiffError("identity columns must be unique")
    for column in columns:
        if not isinstance(column, str) or _COLUMN_NAME.fullmatch(column) is None:
            raise StateDiffError(f"invalid identity column name: {column!r}")
    return columns


def _compute_row_identity(
    row: Mapping[str, Any],
    columns: tuple[str, ...],
    *,
    key: bytes,
    run_id: str,
    table: str,
) -> tuple[str, int]:
    """Compute the HMAC identity and return it with its encoded component byte total."""
    parts: list[bytes] = [run_id.encode("ascii"), table.encode("ascii")]
    identity_bytes = 0
    for column in columns:
        if column not in row:
            raise StateDiffError(f"row is missing identity column: {column}")
        value = row[column]
        if value is None or isinstance(value, bool | float):
            raise StateDiffError(
                "identity components must be non-null strings, integers, or bytes"
            )
        if not isinstance(value, str | int | bytes | bytearray | memoryview):
            raise StateDiffError(
                f"unsupported identity component type: {type(value).__name__}"
            )
        encoded = _encoded_value(value)
        if len(encoded) > _MAX_IDENTITY_COMPONENT_BYTES:
            raise StateDiffError("identity component exceeds the byte budget")
        identity_bytes += len(encoded)
        parts.extend((column.encode("ascii"), encoded))
    return _hmac_hex(key, _IDENTITY_DOMAIN, parts), identity_bytes


def row_identity(
    row: Mapping[str, Any],
    identity_columns: Iterable[str],
    *,
    privacy_key: bytes | bytearray | memoryview,
    run_id: str,
    table: str,
) -> str:
    """Return a run- and table-scoped HMAC pseudonym for a row identity."""
    columns = _validate_identity_columns(identity_columns)
    key = _privacy_key(privacy_key)
    _validate_digest(run_id, field="run_id")
    if _TABLE_NAME.fullmatch(table) is None:
        raise StateDiffError("table identifier is not a safe identifier")
    identity, _ = _compute_row_identity(
        row, columns, key=key, run_id=run_id, table=table
    )
    return identity


def _row_body_digest(
    row: Mapping[str, Any],
    identity_columns: tuple[str, ...],
    *,
    privacy_key: bytes,
    run_id: str,
    table: str,
    identity: str,
) -> tuple[str, int]:
    body = {name: value for name, value in row.items() if name not in identity_columns}
    encoded = _encoded_value(body)
    digest = _hmac_hex(
        privacy_key,
        _BODY_DOMAIN,
        (
            run_id.encode("ascii"),
            table.encode("ascii"),
            identity.encode("ascii"),
            encoded,
        ),
    )
    return digest, len(encoded)


def _index_rows(
    rows: Iterable[Mapping[str, Any]],
    identity_columns: tuple[str, ...],
    limits: StateDiffLimits,
    *,
    side: str,
    privacy_key: bytes,
    run_id: str,
    table: str,
) -> tuple[dict[str, str], list[Mapping[str, Any]], int]:
    """Index rows into HMAC-keyed body digests and a bounded structural sample.

    Only up to ``_STRUCTURE_SAMPLE_LIMIT`` rows are retained for structural
    fingerprinting. Later rows are consumed and discarded, so retained row
    references stay bounded regardless of ``max_rows_per_table``.
    """
    index: dict[str, str] = {}
    sampled: list[Mapping[str, Any]] = []
    total_rows = 0
    consumed_bytes = 0
    for position, row in enumerate(rows):
        if position >= limits.max_rows_per_table:
            raise StateDiffError(f"{side} rows exceed the per-table row budget")
        if not isinstance(row, Mapping):
            raise StateDiffError(f"{side} row {position} is not a mapping")
        if len(row) > limits.max_columns:
            raise StateDiffError(f"{side} row {position} exceeds the column budget")
        for column in row:
            if not isinstance(column, str) or _COLUMN_NAME.fullmatch(column) is None:
                raise StateDiffError(f"{side} row {position} has an invalid column name")
        identity, identity_bytes = _compute_row_identity(
            row,
            identity_columns,
            key=privacy_key,
            run_id=run_id,
            table=table,
        )
        if identity in index:
            raise StateDiffError(
                f"duplicate row identity in {side} state; identity columns are not unique"
            )
        body_digest, encoded_bytes = _row_body_digest(
            row,
            identity_columns,
            privacy_key=privacy_key,
            run_id=run_id,
            table=table,
            identity=identity,
        )
        # The byte budget covers both encoded identity components and the
        # encoded row body, so wide identity columns cannot bypass the ceiling.
        consumed_bytes += encoded_bytes + identity_bytes
        if consumed_bytes > limits.max_table_bytes:
            raise StateDiffError(f"{side} rows exceed the per-table byte budget")
        index[identity] = body_digest
        if len(sampled) < _STRUCTURE_SAMPLE_LIMIT:
            sampled.append(row)
        total_rows += 1
    return index, sampled, total_rows


def _table_structure(sampled: list[Mapping[str, Any]], total_rows: int) -> dict[str, Any]:
    """Describe table shape from a bounded sample with the full-count length bucket."""
    if not sampled:
        return {"t": "null"}
    node = structure([dict(row) for row in sampled])
    node["len_bucket"] = size_bucket(total_rows)
    return node


def _bucket_upper(bucket: str) -> int:
    if bucket == "0":
        return 0
    return int(bucket.removeprefix("<="))


def diff_table(
    table: str,
    *,
    before: Iterable[Mapping[str, Any]],
    after: Iterable[Mapping[str, Any]],
    identity_columns: Iterable[str],
    allowed_tables: frozenset[str] | set[str],
    privacy_key: bytes | bytearray | memoryview,
    run_id: str,
    limits: StateDiffLimits | None = None,
) -> dict[str, Any]:
    """Compare one allowlisted table and return value-free change evidence."""
    policy = limits or StateDiffLimits()
    if not isinstance(table, str) or _TABLE_NAME.fullmatch(table) is None:
        raise StateDiffError("table identifier is not a safe identifier")
    if table not in allowed_tables:
        raise StateDiffError(f"table is not in the explicit allowlist: {table}")
    columns = _validate_identity_columns(identity_columns)
    if len(columns) > policy.max_identity_columns:
        raise StateDiffError("too many identity columns")
    key = _privacy_key(privacy_key)
    _validate_digest(run_id, field="run_id")

    before_index, before_sample, before_total = _index_rows(
        before,
        columns,
        policy,
        side="before",
        privacy_key=key,
        run_id=run_id,
        table=table,
    )
    after_index, after_sample, after_total = _index_rows(
        after,
        columns,
        policy,
        side="after",
        privacy_key=key,
        run_id=run_id,
        table=table,
    )

    added = sorted(set(after_index) - set(before_index))
    deleted = sorted(set(before_index) - set(after_index))
    common = set(before_index) & set(after_index)
    modified = sorted(
        identity for identity in common if before_index[identity] != after_index[identity]
    )
    unchanged = len(common) - len(modified)
    changed = (
        [{"identity": identity, "change": "added"} for identity in added]
        + [{"identity": identity, "change": "deleted"} for identity in deleted]
        + [{"identity": identity, "change": "modified"} for identity in modified]
    )
    if len(changed) > policy.max_changed_identities:
        raise StateDiffError("changed identities exceed the budget; refusing a partial diff")

    structure_before = _table_structure(before_sample, before_total)
    structure_after = _table_structure(after_sample, after_total)
    return {
        "table": table,
        "identity_columns": list(columns),
        "before_count_bucket": size_bucket(before_total),
        "after_count_bucket": size_bucket(after_total),
        "added_bucket": size_bucket(len(added)),
        "deleted_bucket": size_bucket(len(deleted)),
        "modified_bucket": size_bucket(len(modified)),
        "unchanged_bucket": size_bucket(unchanged),
        "changed_identities": sorted(
            changed, key=lambda entry: (entry["change"], entry["identity"])
        ),
        "structure_before": structure_before,
        "structure_after": structure_after,
        "structure_changed": structure_before != structure_after,
    }


def _totals_unchanged_bucket(tables: Sequence[Mapping[str, Any]]) -> str:
    """Return the deterministic aggregate unchanged bucket for a table list."""
    return size_bucket(
        sum(_bucket_upper(summary["unchanged_bucket"]) for summary in tables)
    )


def diff_tables(
    tables: Mapping[str, Mapping[str, Any]],
    *,
    run_id: str,
    allowed_tables: frozenset[str] | set[str],
    privacy_key: bytes | bytearray | memoryview,
    limits: StateDiffLimits | None = None,
) -> dict[str, Any]:
    """Compare bounded tables into one unsigned ``shadow-state-diff/v1`` document."""
    policy = limits or StateDiffLimits()
    _validate_digest(run_id, field="run_id")
    key = _privacy_key(privacy_key)
    if not isinstance(tables, Mapping) or not tables:
        raise StateDiffError("at least one table is required")
    if len(tables) > policy.max_tables:
        raise StateDiffError("too many tables")

    summaries: list[dict[str, Any]] = []
    for table in sorted(tables):
        spec = tables[table]
        if not isinstance(spec, Mapping) or set(spec) != {
            "before",
            "after",
            "identity_columns",
        }:
            raise StateDiffError(f"table specification for {table} is malformed")
        summaries.append(
            diff_table(
                table,
                before=spec["before"],
                after=spec["after"],
                identity_columns=spec["identity_columns"],
                allowed_tables=allowed_tables,
                privacy_key=key,
                run_id=run_id,
                limits=policy,
            )
        )

    def changed_total(change: str) -> str:
        count = sum(
            1
            for summary in summaries
            for entry in summary["changed_identities"]
            if entry["change"] == change
        )
        return size_bucket(count)

    document = {
        "$schema": SCHEMA,
        "created_at": utc_now(),
        "disposition": "compared",
        "identity_protection": IDENTITY_PROTECTION,
        "run_id": run_id,
        "tables": summaries,
        "totals": {
            "tables": len(summaries),
            "added_bucket": changed_total("added"),
            "deleted_bucket": changed_total("deleted"),
            "modified_bucket": changed_total("modified"),
            "unchanged_bucket": _totals_unchanged_bucket(summaries),
        },
    }
    valid, message = validate_state_diff(document, require_signature=False)
    if not valid:
        raise StateDiffError(message)
    return document


def _validate_table(summary: object) -> str | None:
    if not isinstance(summary, dict) or set(summary) != _TABLE_FIELDS:
        return "state-diff table fields are incomplete or unexpected"
    table = summary.get("table")
    if not isinstance(table, str) or _TABLE_NAME.fullmatch(table) is None:
        return "invalid state-diff table identifier"
    columns = summary.get("identity_columns")
    if (
        not isinstance(columns, list)
        or not columns
        or len(columns) > MAX_IDENTITY_COLUMNS
        or len(set(columns)) != len(columns)
        or any(
            not isinstance(column, str) or _COLUMN_NAME.fullmatch(column) is None
            for column in columns
        )
    ):
        return "invalid state-diff identity columns"
    for field in (
        "before_count_bucket",
        "after_count_bucket",
        "added_bucket",
        "deleted_bucket",
        "modified_bucket",
        "unchanged_bucket",
    ):
        bucket = summary.get(field)
        if not isinstance(bucket, str) or not is_bucket(bucket):
            return f"invalid state-diff bucket: {field}"
    changed = summary.get("changed_identities")
    if not isinstance(changed, list) or len(changed) > MAX_CHANGED_IDENTITIES:
        return "invalid state-diff changed identities"
    seen: set[str] = set()
    counts = dict.fromkeys(_CHANGE_CLASSES, 0)
    previous: tuple[str, str] | None = None
    for entry in changed:
        if not isinstance(entry, dict) or set(entry) != _CHANGED_IDENTITY_FIELDS:
            return "invalid state-diff changed identity entry"
        identity = entry.get("identity")
        change = entry.get("change")
        if not isinstance(identity, str) or _DIGEST.fullmatch(identity) is None:
            return "state-diff identity is not an opaque HMAC digest"
        if not isinstance(change, str) or change not in _CHANGE_CLASSES:
            return "invalid state-diff change class"
        if identity in seen:
            return "duplicate state-diff identity within a table"
        order_key = (change, identity)
        if previous is not None and order_key <= previous:
            return "state-diff identities are not in canonical order"
        previous = order_key
        seen.add(identity)
        counts[change] += 1
    for change in _CHANGE_CLASSES:
        if summary.get(f"{change}_bucket") != size_bucket(counts[change]):
            return f"state-diff {change} bucket does not match changed identities"
    for field in ("structure_before", "structure_after"):
        if not structure_is_value_free(summary.get(field)):
            return f"state-diff {field} is not value-free"
    structure_changed = summary.get("structure_changed")
    if not isinstance(structure_changed, bool):
        return "invalid state-diff structure_changed flag"
    if structure_changed != (summary["structure_before"] != summary["structure_after"]):
        return "state-diff structure_changed flag is inconsistent"
    return None


def validate_state_diff(document: object, *, require_signature: bool = True) -> tuple[bool, str]:
    """Validate a state-diff document against the strict v1 schema."""
    expected = set(_DOCUMENT_FIELDS)
    if not require_signature:
        expected.discard("signature")
    if not isinstance(document, dict) or set(document) != expected:
        return False, "state-diff fields are incomplete or unexpected"
    if document.get("$schema") != SCHEMA:
        return False, "unsupported state-diff schema"
    if document.get("identity_protection") != IDENTITY_PROTECTION:
        return False, "unsupported state-diff identity protection"
    created_at = document.get("created_at")
    if not isinstance(created_at, str) or _TIMESTAMP.fullmatch(created_at) is None:
        return False, "invalid state-diff timestamp"
    if document.get("disposition") != "compared":
        return False, "invalid state-diff disposition"
    run_id = document.get("run_id")
    if not isinstance(run_id, str) or _DIGEST.fullmatch(run_id) is None:
        return False, "invalid state-diff run binding"
    tables = document.get("tables")
    if not isinstance(tables, list) or not tables or len(tables) > MAX_TABLES:
        return False, "invalid state-diff table list"
    names: list[str] = []
    for summary in tables:
        failure = _validate_table(summary)
        if failure is not None:
            return False, failure
        assert isinstance(summary, dict)
        names.append(summary["table"])
    if names != sorted(set(names)):
        return False, "state-diff tables are duplicated or not in canonical order"
    totals = document.get("totals")
    if not isinstance(totals, dict) or set(totals) != _TOTAL_FIELDS:
        return False, "invalid state-diff totals"
    if totals.get("tables") != len(tables):
        return False, "state-diff totals do not match the table list"
    for field in ("added_bucket", "deleted_bucket", "modified_bucket"):
        change = field.removesuffix("_bucket")
        expected_count = sum(
            1
            for summary in tables
            for entry in summary["changed_identities"]
            if entry["change"] == change
        )
        if totals.get(field) != size_bucket(expected_count):
            return False, f"state-diff total bucket is inconsistent: {field}"
    unchanged = totals.get("unchanged_bucket")
    if not isinstance(unchanged, str) or not is_bucket(unchanged):
        return False, "invalid state-diff total bucket: unchanged_bucket"
    # Recompute unchanged_bucket deterministically from per-table buckets so a
    # tampered or hand-authored document cannot carry an inconsistent total.
    if unchanged != _totals_unchanged_bucket(tables):
        return False, "state-diff total unchanged bucket is inconsistent"
    if require_signature:
        signature = document.get("signature")
        if not isinstance(signature, dict) or set(signature) != {
            "algorithm",
            "key_id",
            "public_key",
            "value",
        }:
            return False, "state-diff signature is missing"
    return True, "state-diff document is valid"


def verify_state_diff(
    document: dict[str, Any], trusted_key_ids: set[str] | None = None
) -> tuple[bool, str]:
    """Validate the schema and verify its signature against trusted signers."""
    valid, message = validate_state_diff(document)
    if not valid:
        return False, message
    return verify_document(document, trusted_key_ids)


def write_state_diff(path: Path, document: dict[str, Any], signing_key: Path) -> dict[str, Any]:
    """Sign and persist a state-diff document after strict validation."""
    valid, message = validate_state_diff(document, require_signature=False)
    if not valid:
        raise StateDiffError(message)
    signed = write_signed(path, document, signing_key)
    valid, message = validate_state_diff(signed)
    if not valid:
        raise StateDiffError(message)
    return signed


def contains_no_raw_values(document: Mapping[str, Any], sentinels: Iterable[str]) -> bool:
    """Return whether no test sentinel occurs in the canonical evidence."""
    serialised = canonical_json(document)
    return all(sentinel not in serialised for sentinel in sentinels)
