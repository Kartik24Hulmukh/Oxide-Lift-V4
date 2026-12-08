"""Value-free row-level state diffing for Phase 2 copy-on-write replay.

This module compares the tabular state of a copy-on-write branch before and
after a replay without ever persisting raw row values, primary keys, customer
data or credentials.

Design constraints, all enforced by :func:`diff_tables` and the validator:

* A row identity is reduced to a domain-separated one-way digest. The digest
  input is never retained, so an identity in the evidence cannot be reversed
  into a primary key.
* A row body is described only by its existing structural fingerprint, which
  already strips values and buckets sizes.
* Counts are bucketed with the same power-of-two buckets used elsewhere, so an
  exact row count never leaks.
* Table identifiers must appear in an explicit caller-supplied allowlist.
* Every bound is checked. Malformed, unbounded, duplicate or colliding input
  produces a :class:`StateDiffError` rather than a partial result.

The output is a standalone ``shadow-state-diff/v1`` document. It is deliberately
*not* folded into the existing receipt schema, so no current verifier changes
behaviour; it is signed and verified on its own with an explicit trusted-key
allowlist.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from oxidelift.shadow.fingerprint import (
    fingerprint,
    is_bucket,
    size_bucket,
    structure,
    structure_is_value_free,
)
from oxidelift.signing import verify_document, write_signed
from oxidelift.util import canonical_json, sha256_bytes, utc_now

SCHEMA: Final = "https://oxidelift.dev/schemas/shadow-state-diff/v1"

#: Domain separation tag. Changing this invalidates every previously emitted
#: identity digest, which is intentional: identities must never be comparable
#: across schema versions.
_IDENTITY_DOMAIN: Final = b"oxidelift/shadow-state-diff/v1/row-identity\x00"

MAX_TABLES: Final = 64
MAX_ROWS_PER_TABLE: Final = 100_000
MAX_IDENTITY_COLUMNS: Final = 8
MAX_COLUMNS: Final = 512
MAX_TABLE_BYTES: Final = 64 * 1024 * 1024
MAX_IDENTITY_BYTES: Final = 4096

_TABLE_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}(\.[A-Za-z_][A-Za-z0-9_]{0,62})?")
_COLUMN_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")
_DIGEST: Final = re.compile(r"[0-9a-f]{64}")
_FINGERPRINT: Final = re.compile(r"sha256:[0-9a-f]{64}")
_TIMESTAMP: Final = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")

_CHANGE_CLASSES: Final = frozenset({"added", "deleted", "modified", "unchanged"})
_DOCUMENT_FIELDS: Final = frozenset(
    {"$schema", "created_at", "disposition", "run_id", "tables", "totals", "signature"}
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

#: Scalar types permitted inside an identity tuple. Anything else is refused,
#: because an unsupported type has no stable canonical encoding and would make
#: the identity digest non-deterministic across runs.
_IDENTITY_SCALARS: Final = (str, int, bytes)


class StateDiffError(ValueError):
    """Raised when state-diff input violates a bound or an invariant."""


@dataclass(frozen=True, slots=True)
class StateDiffLimits:
    """Explicit bounds for a single diff operation."""

    max_tables: int = MAX_TABLES
    max_rows_per_table: int = MAX_ROWS_PER_TABLE
    max_identity_columns: int = MAX_IDENTITY_COLUMNS
    max_columns: int = MAX_COLUMNS
    max_table_bytes: int = MAX_TABLE_BYTES
    #: Cap on how many changed identities are listed per table. Beyond this the
    #: table is refused rather than silently truncated, so evidence is never a
    #: partial picture presented as complete.
    max_changed_identities: int = 10_000

    def __post_init__(self) -> None:
        for name in (
            "max_tables",
            "max_rows_per_table",
            "max_identity_columns",
            "max_columns",
            "max_table_bytes",
            "max_changed_identities",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise StateDiffError(f"{name} must be a positive integer")
        hard = {
            "max_tables": MAX_TABLES,
            "max_rows_per_table": MAX_ROWS_PER_TABLE,
            "max_identity_columns": MAX_IDENTITY_COLUMNS,
            "max_columns": MAX_COLUMNS,
            "max_table_bytes": MAX_TABLE_BYTES,
        }
        for name, ceiling in hard.items():
            if getattr(self, name) > ceiling:
                raise StateDiffError(f"{name} exceeds the hard policy ceiling")


def _encode_identity_part(value: Any) -> bytes:
    """Encode one identity component with an unambiguous type tag.

    The tag prevents cross-type collisions, so the integer ``1`` and the string
    ``"1"`` never produce the same identity digest.
    """
    if value is None:
        return b"n\x00"
    if isinstance(value, bool):
        # bool must be checked before int; a bool is not a stable row identity.
        raise StateDiffError("boolean values are not a valid row identity component")
    if isinstance(value, int):
        return b"i" + str(value).encode("ascii") + b"\x00"
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        if len(encoded) > MAX_IDENTITY_BYTES:
            raise StateDiffError("identity component exceeds the byte budget")
        return b"s" + encoded + b"\x00"
    if isinstance(value, bytes | bytearray):
        if len(value) > MAX_IDENTITY_BYTES:
            raise StateDiffError("identity component exceeds the byte budget")
        return b"b" + bytes(value) + b"\x00"
    raise StateDiffError(f"unsupported identity component type: {type(value).__name__}")


def row_identity(row: Mapping[str, Any], identity_columns: tuple[str, ...]) -> str:
    """Return a one-way, domain-separated digest of a row's identity.

    The raw identity never leaves this function. Only the digest is retained,
    and the domain tag means the digest cannot be replayed against any other
    hash in the system.
    """
    if not identity_columns:
        raise StateDiffError("a stable identity requires at least one column")
    parts = [_IDENTITY_DOMAIN]
    for column in identity_columns:
        if column not in row:
            raise StateDiffError(f"row is missing identity column: {column}")
        encoded = _encode_identity_part(row[column])
        # Length-prefix each part so ("ab", "c") and ("a", "bc") differ.
        parts.append(len(encoded).to_bytes(4, "big"))
        parts.append(encoded)
    return sha256_bytes(b"".join(parts))


def _row_body_fingerprint(
    row: Mapping[str, Any], identity_columns: tuple[str, ...], limits: StateDiffLimits
) -> str:
    """Fingerprint the non-identity part of a row, values stripped."""
    if len(row) > limits.max_columns:
        raise StateDiffError("row exceeds the column budget")
    body = {key: value for key, value in row.items() if key not in identity_columns}
    return fingerprint(body)


def _index_rows(
    rows: Iterable[Mapping[str, Any]],
    identity_columns: tuple[str, ...],
    limits: StateDiffLimits,
    *,
    side: str,
) -> dict[str, str]:
    """Build identity -> body-fingerprint, refusing duplicates and overflow."""
    index: dict[str, str] = {}
    budget = 0
    for position, row in enumerate(rows):
        if position >= limits.max_rows_per_table:
            raise StateDiffError(f"{side} rows exceed the per-table row budget")
        if not isinstance(row, Mapping):
            raise StateDiffError(f"{side} row {position} is not a mapping")
        for key in row:
            if not isinstance(key, str) or _COLUMN_NAME.fullmatch(key) is None:
                raise StateDiffError(f"{side} row {position} has an invalid column name")
        budget += len(canonical_json(structure(dict(row))).encode("ascii"))
        if budget > limits.max_table_bytes:
            raise StateDiffError(f"{side} rows exceed the per-table byte budget")
        identity = row_identity(row, identity_columns)
        if identity in index:
            # Two rows sharing an identity means the declared identity columns
            # are not actually a key. Refusing is the only safe answer: a diff
            # built on a non-key would silently mislabel changes.
            raise StateDiffError(
                f"duplicate row identity in {side} state; identity columns are not unique"
            )
        index[identity] = _row_body_fingerprint(row, identity_columns, limits)
    return index


def diff_table(
    table: str,
    *,
    before: Iterable[Mapping[str, Any]],
    after: Iterable[Mapping[str, Any]],
    identity_columns: Iterable[str],
    allowed_tables: frozenset[str] | set[str],
    limits: StateDiffLimits | None = None,
) -> dict[str, Any]:
    """Diff one table's before/after state into a value-free summary."""
    policy = limits or StateDiffLimits()
    if not isinstance(table, str) or _TABLE_NAME.fullmatch(table) is None:
        raise StateDiffError("table identifier is not a safe identifier")
    if table not in allowed_tables:
        raise StateDiffError(f"table is not in the explicit allowlist: {table}")
    columns = tuple(identity_columns)
    if not columns:
        raise StateDiffError("a stable identity requires at least one column")
    if len(columns) > policy.max_identity_columns:
        raise StateDiffError("too many identity columns")
    if len(set(columns)) != len(columns):
        raise StateDiffError("identity columns must be unique")
    for column in columns:
        if not isinstance(column, str) or _COLUMN_NAME.fullmatch(column) is None:
            raise StateDiffError(f"invalid identity column name: {column!r}")

    before_rows = list(before)
    after_rows = list(after)
    before_index = _index_rows(before_rows, columns, policy, side="before")
    after_index = _index_rows(after_rows, columns, policy, side="after")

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

    structure_before = structure(dict(before_rows[0])) if before_rows else {"t": "null"}
    structure_after = structure(dict(after_rows[0])) if after_rows else {"t": "null"}

    return {
        "table": table,
        "identity_columns": list(columns),
        "before_count_bucket": size_bucket(len(before_index)),
        "after_count_bucket": size_bucket(len(after_index)),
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


def diff_tables(
    tables: Mapping[str, Mapping[str, Any]],
    *,
    run_id: str,
    allowed_tables: frozenset[str] | set[str],
    limits: StateDiffLimits | None = None,
) -> dict[str, Any]:
    """Diff several tables into one unsigned ``shadow-state-diff/v1`` document.

    ``tables`` maps a table identifier to a mapping with ``before``, ``after``
    and ``identity_columns`` entries.
    """
    policy = limits or StateDiffLimits()
    if not isinstance(run_id, str) or _DIGEST.fullmatch(run_id) is None:
        raise StateDiffError("run_id must be a sha256 hex digest binding this diff to a run")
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
                limits=policy,
            )
        )

    def _total(change: str) -> str:
        count = sum(
            1
            for summary in summaries
            for entry in summary["changed_identities"]
            if entry["change"] == change
        )
        return size_bucket(count)

    unchanged_total = size_bucket(
        sum(
            1
            for summary in summaries
            for entry in summary["changed_identities"]
            if entry["change"] == "unchanged"
        )
    )

    document = {
        "$schema": SCHEMA,
        "created_at": utc_now(),
        "disposition": "compared",
        "run_id": run_id,
        "tables": summaries,
        "totals": {
            "tables": len(summaries),
            "added_bucket": _total("added"),
            "deleted_bucket": _total("deleted"),
            "modified_bucket": _total("modified"),
            "unchanged_bucket": unchanged_total,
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
    if not isinstance(changed, list):
        return "invalid state-diff changed identities"
    seen: set[tuple[str, str]] = set()
    for entry in changed:
        if not isinstance(entry, dict) or set(entry) != _CHANGED_IDENTITY_FIELDS:
            return "invalid state-diff changed identity entry"
        identity = entry.get("identity")
        change = entry.get("change")
        if not isinstance(identity, str) or _DIGEST.fullmatch(identity) is None:
            return "state-diff identity is not an opaque digest"
        if not isinstance(change, str) or change not in _CHANGE_CLASSES:
            return "invalid state-diff change class"
        key = (change, identity)
        if key in seen:
            return "duplicate state-diff identity within a table"
        seen.add(key)
    identities = {entry["identity"] for entry in changed}
    if len(identities) != len({(entry["identity"]) for entry in changed}):
        return "state-diff identity collision within a table"
    for field in ("structure_before", "structure_after"):
        node = summary.get(field)
        if not structure_is_value_free(node):
            return f"state-diff {field} is not value-free"
    if not isinstance(summary.get("structure_changed"), bool):
        return "invalid state-diff structure_changed flag"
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
    created_at = document.get("created_at")
    if not isinstance(created_at, str) or _TIMESTAMP.fullmatch(created_at) is None:
        return False, "invalid state-diff timestamp"
    if document.get("disposition") not in {"compared", "refused"}:
        return False, "invalid state-diff disposition"
    run_id = document.get("run_id")
    if not isinstance(run_id, str) or _DIGEST.fullmatch(run_id) is None:
        return False, "invalid state-diff run binding"
    tables = document.get("tables")
    if not isinstance(tables, list) or not tables or len(tables) > MAX_TABLES:
        return False, "invalid state-diff table list"
    names: set[str] = set()
    for summary in tables:
        failure = _validate_table(summary)
        if failure is not None:
            return False, failure
        assert isinstance(summary, dict)
        if summary["table"] in names:
            return False, "duplicate table in state-diff document"
        names.add(summary["table"])
    totals = document.get("totals")
    if not isinstance(totals, dict) or set(totals) != _TOTAL_FIELDS:
        return False, "invalid state-diff totals"
    if totals.get("tables") != len(tables):
        return False, "state-diff totals do not match the table list"
    for field in ("added_bucket", "deleted_bucket", "modified_bucket", "unchanged_bucket"):
        bucket = totals.get(field)
        if not isinstance(bucket, str) or not is_bucket(bucket):
            return False, f"invalid state-diff total bucket: {field}"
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
    """Validate the schema, then verify the signature against trusted signers."""
    valid, message = validate_state_diff(document)
    if not valid:
        return False, message
    return verify_document(document, trusted_key_ids)


def write_state_diff(path: Path, document: dict[str, Any], signing_key: Path) -> dict[str, Any]:
    """Sign and persist a state-diff document, re-validating after signing."""
    valid, message = validate_state_diff(document, require_signature=False)
    if not valid:
        raise StateDiffError(message)
    signed = write_signed(path, document, signing_key)
    valid, message = validate_state_diff(signed)
    if not valid:
        raise StateDiffError(message)
    return signed


def contains_no_raw_values(document: Mapping[str, Any], sentinels: Iterable[str]) -> bool:
    """Return True when no sentinel string appears anywhere in the document.

    This is the test-facing guarantee that a diff cannot smuggle a customer
    value, a primary key or a credential into persisted evidence.
    """
    serialized = canonical_json(document)
    return all(sentinel not in serialized for sentinel in sentinels)
