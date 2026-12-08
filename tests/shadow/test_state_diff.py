from __future__ import annotations

from pathlib import Path

import pytest

from oxidelift.shadow.state_diff import (
    SCHEMA,
    StateDiffError,
    StateDiffLimits,
    contains_no_raw_values,
    diff_table,
    diff_tables,
    row_identity,
    validate_state_diff,
    verify_state_diff,
    write_state_diff,
)
from oxidelift.signing import create_private_key, public_key_info

RUN_ID = "a" * 64
ALLOWED = frozenset({"public.users", "orders"})


def _users_before() -> list[dict[str, object]]:
    return [
        {"id": 1, "email": "alice@example.com", "status": "active"},
        {"id": 2, "email": "bob@example.com", "status": "active"},
        {"id": 3, "email": "carol@example.com", "status": "active"},
    ]


def _users_after() -> list[dict[str, object]]:
    return [
        {"id": 1, "email": "alice@example.com", "status": "active"},
        {"id": 2, "email": "bob@example.com", "status": "suspended"},
        {"id": 4, "email": "dave@example.com", "status": "active"},
    ]


def test_diff_detects_added_deleted_modified_without_raw_values() -> None:
    summary = diff_table(
        "public.users",
        before=_users_before(),
        after=_users_after(),
        identity_columns=["id"],
        allowed_tables=ALLOWED,
    )
    changes = {entry["change"] for entry in summary["changed_identities"]}
    assert changes == {"added", "deleted", "modified"}
    assert summary["added_bucket"] == "<=1"
    assert summary["deleted_bucket"] == "<=1"
    assert summary["modified_bucket"] == "<=1"
    # No primary key, e-mail, or status value may appear anywhere in the output.
    assert contains_no_raw_values(
        summary,
        [
            "alice@example.com",
            "bob@example.com",
            "carol@example.com",
            "dave@example.com",
            "suspended",
        ],
    )
    # Identities are opaque digests, so a raw primary key cannot be recovered.
    for entry in summary["changed_identities"]:
        assert len(entry["identity"]) == 64
        assert entry["identity"].isalnum()


def test_identity_is_one_way_and_order_independent_of_column_order() -> None:
    row = {"tenant": "acme", "id": 7, "note": "x"}
    first = row_identity(row, ("tenant", "id"))
    again = row_identity(row, ("tenant", "id"))
    assert first == again
    # Changing which columns form the identity changes the digest.
    assert row_identity(row, ("id", "tenant")) != first
    # The raw value never appears in the digest.
    assert "acme" not in first


def test_identity_avoids_cross_type_and_concatenation_collisions() -> None:
    assert row_identity({"k": 1}, ("k",)) != row_identity({"k": "1"}, ("k",))
    left = row_identity({"a": "ab", "b": "c"}, ("a", "b"))
    right = row_identity({"a": "a", "b": "bc"}, ("a", "b"))
    assert left != right


def test_boolean_identity_is_refused() -> None:
    with pytest.raises(StateDiffError, match="boolean"):
        row_identity({"flag": True}, ("flag",))


def test_table_must_be_allowlisted_and_safe() -> None:
    with pytest.raises(StateDiffError, match="allowlist"):
        diff_table(
            "secret_table",
            before=[],
            after=[],
            identity_columns=["id"],
            allowed_tables=ALLOWED,
        )
    with pytest.raises(StateDiffError, match="safe identifier"):
        diff_table(
            "drop;table",
            before=[],
            after=[],
            identity_columns=["id"],
            allowed_tables=ALLOWED,
        )


def test_duplicate_identity_fails_closed() -> None:
    rows: list[dict[str, object]] = [{"id": 1, "v": "a"}, {"id": 1, "v": "b"}]
    with pytest.raises(StateDiffError, match="duplicate row identity"):
        diff_table(
            "public.users",
            before=rows,
            after=[],
            identity_columns=["id"],
            allowed_tables=ALLOWED,
        )


def test_unsupported_scalar_type_is_refused() -> None:
    with pytest.raises(StateDiffError, match="unsupported identity component"):
        diff_table(
            "orders",
            before=[{"id": 1.5, "v": "a"}],
            after=[],
            identity_columns=["id"],
            allowed_tables=ALLOWED,
        )


def test_row_budget_is_enforced() -> None:
    limits = StateDiffLimits(max_rows_per_table=1)
    with pytest.raises(StateDiffError, match="row budget"):
        diff_table(
            "orders",
            before=[{"id": 1}, {"id": 2}],
            after=[],
            identity_columns=["id"],
            allowed_tables=ALLOWED,
            limits=limits,
        )


def test_limits_reject_non_positive_and_over_ceiling_values() -> None:
    with pytest.raises(StateDiffError, match="positive integer"):
        StateDiffLimits(max_tables=0)
    with pytest.raises(StateDiffError, match="hard policy ceiling"):
        StateDiffLimits(max_tables=10_000)


def test_missing_identity_column_is_refused() -> None:
    with pytest.raises(StateDiffError, match="missing identity column"):
        diff_table(
            "orders",
            before=[{"other": 1}],
            after=[],
            identity_columns=["id"],
            allowed_tables=ALLOWED,
        )


def test_structure_change_is_flagged() -> None:
    summary = diff_table(
        "orders",
        before=[{"id": 1, "total": 10}],
        after=[{"id": 1, "total": 10, "coupon": "x"}],
        identity_columns=["id"],
        allowed_tables=ALLOWED,
    )
    assert summary["structure_changed"] is True


def test_diff_tables_builds_valid_document_bound_to_run() -> None:
    document = diff_tables(
        {
            "public.users": {
                "before": _users_before(),
                "after": _users_after(),
                "identity_columns": ["id"],
            }
        },
        run_id=RUN_ID,
        allowed_tables=ALLOWED,
    )
    assert document["$schema"] == SCHEMA
    assert document["run_id"] == RUN_ID
    valid, message = validate_state_diff(document, require_signature=False)
    assert valid, message
    assert document["totals"]["tables"] == 1


def test_diff_tables_rejects_non_digest_run_id() -> None:
    with pytest.raises(StateDiffError, match="run_id"):
        diff_tables(
            {
                "orders": {
                    "before": [{"id": 1}],
                    "after": [{"id": 1}],
                    "identity_columns": ["id"],
                }
            },
            run_id="not-a-digest",
            allowed_tables=ALLOWED,
        )


def test_signed_document_round_trips_and_rejects_tampering(tmp_path: Path) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    document = diff_tables(
        {
            "orders": {
                "before": [{"id": 1, "total": 10}],
                "after": [{"id": 1, "total": 20}],
                "identity_columns": ["id"],
            }
        },
        run_id=RUN_ID,
        allowed_tables=ALLOWED,
    )
    signed = write_state_diff(tmp_path / "diff.json", document, key)
    trusted = {public_key_info(key)["key_id"]}
    assert verify_state_diff(signed, trusted)[0]
    # Untrusted signer is rejected.
    assert not verify_state_diff(signed, {"sha256:" + "0" * 64})[0]
    # Tampering with a bucket invalidates the signature.
    tampered = dict(signed)
    tampered["totals"] = dict(signed["totals"], modified_bucket="<=1024")
    assert not verify_state_diff(tampered, trusted)[0]


def test_validate_rejects_identity_that_is_not_opaque_digest() -> None:
    document = diff_tables(
        {
            "orders": {
                "before": [{"id": 1}],
                "after": [{"id": 2}],
                "identity_columns": ["id"],
            }
        },
        run_id=RUN_ID,
        allowed_tables=ALLOWED,
    )
    document["tables"][0]["changed_identities"][0]["identity"] = "raw-primary-key"
    valid, message = validate_state_diff(document, require_signature=False)
    assert not valid
    assert "opaque digest" in message


def test_empty_side_is_handled_as_full_add_or_delete() -> None:
    summary = diff_table(
        "orders",
        before=[],
        after=[{"id": 1, "total": 10}],
        identity_columns=["id"],
        allowed_tables=ALLOWED,
    )
    assert summary["structure_before"] == {"t": "null"}
    changes = {entry["change"] for entry in summary["changed_identities"]}
    assert changes == {"added"}
