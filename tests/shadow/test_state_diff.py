from __future__ import annotations

from pathlib import Path

import pytest

from oxidelift.shadow.state_diff import (
    IDENTITY_PROTECTION,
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
OTHER_RUN_ID = "b" * 64
PRIVACY_KEY = bytes(range(32))
OTHER_PRIVACY_KEY = bytes(range(1, 33))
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
        {"id": 2, "email": "bob@example.com", "status": "paused"},
        {"id": 4, "email": "dave@example.com", "status": "active"},
    ]


def _diff_table(**overrides: object) -> dict[str, object]:
    arguments: dict[str, object] = {
        "table": "public.users",
        "before": _users_before(),
        "after": _users_after(),
        "identity_columns": ["id"],
        "allowed_tables": ALLOWED,
        "privacy_key": PRIVACY_KEY,
        "run_id": RUN_ID,
    }
    arguments.update(overrides)
    return diff_table(**arguments)  # type: ignore[arg-type]


def _document() -> dict[str, object]:
    return diff_tables(
        {
            "public.users": {
                "before": _users_before(),
                "after": _users_after(),
                "identity_columns": ["id"],
            }
        },
        run_id=RUN_ID,
        allowed_tables=ALLOWED,
        privacy_key=PRIVACY_KEY,
    )


def test_detects_same_shape_value_change_without_persisting_values() -> None:
    summary = _diff_table()
    changes = {entry["change"] for entry in summary["changed_identities"]}
    assert changes == {"added", "deleted", "modified"}
    assert summary["added_bucket"] == "<=1"
    assert summary["deleted_bucket"] == "<=1"
    assert summary["modified_bucket"] == "<=1"
    assert contains_no_raw_values(
        summary,
        [
            "alice@example.com",
            "bob@example.com",
            "carol@example.com",
            "dave@example.com",
            "active",
            "paused",
        ],
    )
    for entry in summary["changed_identities"]:
        assert len(entry["identity"]) == 64
        assert entry["identity"].isalnum()


def test_identity_is_deterministic_within_one_scope() -> None:
    row = {"tenant": "acme", "id": 7, "note": "x"}
    first = row_identity(
        row,
        ("tenant", "id"),
        privacy_key=PRIVACY_KEY,
        run_id=RUN_ID,
        table="orders",
    )
    again = row_identity(
        row,
        ("tenant", "id"),
        privacy_key=PRIVACY_KEY,
        run_id=RUN_ID,
        table="orders",
    )
    assert first == again
    assert "acme" not in first


def test_identity_is_unlinkable_across_key_run_table_and_column_scope() -> None:
    row = {"tenant": "acme", "id": 7}

    def identity(
        *,
        key: bytes = PRIVACY_KEY,
        run_id: str = RUN_ID,
        table: str = "orders",
        columns: tuple[str, ...] = ("tenant", "id"),
    ) -> str:
        return row_identity(
            row,
            columns,
            privacy_key=key,
            run_id=run_id,
            table=table,
        )

    baseline = identity()
    assert identity(key=OTHER_PRIVACY_KEY) != baseline
    assert identity(run_id=OTHER_RUN_ID) != baseline
    assert identity(table="public.users") != baseline
    assert identity(columns=("id", "tenant")) != baseline


def test_privacy_key_must_be_exactly_32_bytes() -> None:
    with pytest.raises(StateDiffError, match="exactly 32 bytes"):
        row_identity(
            {"id": 1},
            ("id",),
            privacy_key=b"short",
            run_id=RUN_ID,
            table="orders",
        )


def test_identity_avoids_cross_type_and_concatenation_collisions() -> None:
    def identity(row: dict[str, object], columns: tuple[str, ...]) -> str:
        return row_identity(
            row,
            columns,
            privacy_key=PRIVACY_KEY,
            run_id=RUN_ID,
            table="orders",
        )

    assert identity({"k": 1}, ("k",)) != identity({"k": "1"}, ("k",))
    assert identity({"a": "ab", "b": "c"}, ("a", "b")) != identity(
        {"a": "a", "b": "bc"}, ("a", "b")
    )


@pytest.mark.parametrize("invalid", [True, None, 1.5])
def test_unstable_identity_types_are_refused(invalid: object) -> None:
    with pytest.raises(StateDiffError, match="identity components"):
        row_identity(
            {"id": invalid},
            ("id",),
            privacy_key=PRIVACY_KEY,
            run_id=RUN_ID,
            table="orders",
        )


def test_table_must_be_allowlisted_and_safe() -> None:
    with pytest.raises(StateDiffError, match="allowlist"):
        _diff_table(table="secret_table")
    with pytest.raises(StateDiffError, match="safe identifier"):
        _diff_table(table="drop;table")


def test_duplicate_identity_fails_closed() -> None:
    rows = [{"id": 1, "v": "a"}, {"id": 1, "v": "b"}]
    with pytest.raises(StateDiffError, match="duplicate row identity"):
        _diff_table(table="orders", before=rows, after=[])


def test_row_budget_and_byte_budget_are_enforced() -> None:
    with pytest.raises(StateDiffError, match="row budget"):
        _diff_table(
            table="orders",
            before=[{"id": 1}, {"id": 2}],
            after=[],
            limits=StateDiffLimits(max_rows_per_table=1),
        )
    with pytest.raises(StateDiffError, match="byte budget"):
        _diff_table(
            table="orders",
            before=[{"id": 1, "value": "large-value"}],
            after=[],
            limits=StateDiffLimits(max_table_bytes=8),
        )


def test_identity_bytes_count_toward_table_byte_budget() -> None:
    row = {"id": "x" * 900, "value": "tiny"}
    with pytest.raises(StateDiffError, match="byte budget"):
        _diff_table(
            table="orders",
            before=[row],
            after=[],
            limits=StateDiffLimits(max_table_bytes=64),
        )


def test_structure_evidence_uses_only_a_bounded_row_sample() -> None:
    rows = [{"id": item, "value": item} for item in range(64)]
    summary = _diff_table(table="orders", before=rows, after=rows)
    assert summary["before_count_bucket"] == "<=64"
    assert summary["after_count_bucket"] == "<=64"
    assert summary["structure_before"]["len_bucket"] == "<=32"
    assert summary["structure_after"]["len_bucket"] == "<=32"


def test_mixed_nested_mapping_keys_fail_closed_before_sorting() -> None:
    with pytest.raises(StateDiffError, match="nested mapping keys"):
        _diff_table(
            table="orders",
            before=[{"id": 1, "payload": {"safe": "a", 2: "bad"}}],
            after=[],
        )


def test_missing_identity_column_is_refused() -> None:
    with pytest.raises(StateDiffError, match="missing identity column"):
        _diff_table(table="orders", before=[{"other": 1}], after=[])


def test_structure_change_is_flagged() -> None:
    summary = _diff_table(
        table="orders",
        before=[{"id": 1, "total": 10}],
        after=[{"id": 1, "total": 10, "coupon": "x"}],
    )
    assert summary["structure_changed"] is True


def test_diff_tables_builds_valid_run_bound_document() -> None:
    document = _document()
    assert document["$schema"] == SCHEMA
    assert document["run_id"] == RUN_ID
    assert document["identity_protection"] == IDENTITY_PROTECTION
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
            privacy_key=PRIVACY_KEY,
        )


def test_signed_document_round_trips_and_rejects_tampering(tmp_path: Path) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    document = _document()
    signed = write_state_diff(tmp_path / "diff.json", document, key)
    trusted = {public_key_info(key)["key_id"]}
    assert verify_state_diff(signed, trusted)[0]
    assert not verify_state_diff(signed, {"sha256:" + "0" * 64})[0]
    tampered = dict(signed)
    tampered["totals"] = dict(signed["totals"], modified_bucket="<=1024")
    assert not verify_state_diff(tampered, trusted)[0]


def test_validator_rejects_non_hmac_identity() -> None:
    document = _document()
    document["tables"][0]["changed_identities"][0]["identity"] = "raw-primary-key"
    valid, message = validate_state_diff(document, require_signature=False)
    assert not valid
    assert "HMAC digest" in message


def test_validator_rejects_inconsistent_change_bucket() -> None:
    document = _document()
    document["tables"][0]["added_bucket"] = "0"
    valid, message = validate_state_diff(document, require_signature=False)
    assert not valid
    assert "does not match" in message


def test_validator_rejects_inconsistent_total_unchanged_bucket() -> None:
    document = _document()
    document["totals"] = dict(document["totals"], unchanged_bucket="<=1024")
    valid, message = validate_state_diff(document, require_signature=False)
    assert not valid
    assert "unchanged bucket is inconsistent" in message


def test_empty_side_is_handled_as_full_add() -> None:
    summary = _diff_table(
        table="orders",
        before=[],
        after=[{"id": 1, "total": 10}],
    )
    assert summary["structure_before"] == {"t": "null"}
    changes = {entry["change"] for entry in summary["changed_identities"]}
    assert changes == {"added"}
