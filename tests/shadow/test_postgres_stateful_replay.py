from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from oxidelift.shadow.state_diff import (
    contains_no_raw_values,
    diff_tables,
    verify_state_diff,
    write_state_diff,
)
from oxidelift.signing import create_private_key, public_key_info

from .postgres_support import (
    PRIVATE_MARKERS,
    DisposableDatabases,
    PostgresFixture,
)

CONTROL_MARKERS = (
    "postgresql://",
    "PGPASSWORD",
    "CREATE DATABASE",
    "DROP DATABASE",
)
pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(
        not os.environ.get("OXIDELIFT_TEST_DATABASE_URL"),
        reason="set OXIDELIFT_TEST_DATABASE_URL for disposable PostgreSQL tests",
    ),
]


def _signed_diff(
    fixture: PostgresFixture,
    tmp_path: Path,
    *,
    privacy_key: bytes,
) -> dict[str, Any]:
    with fixture.disposable_databases() as databases:
        fixture.mutate_after(databases)
        before = fixture.snapshot(databases.before)
        after = fixture.snapshot(databases.after)
        document = diff_tables(
            fixture.state_diff_input(before, after),
            run_id="a" * 64,
            allowed_tables={"public.accounts"},
            privacy_key=privacy_key,
        )
        key = tmp_path / "state-diff-key.pem"
        create_private_key(key)
        signed = write_state_diff(tmp_path / "state-diff.json", document, key)
        trusted = {public_key_info(key)["key_id"]}
        assert verify_state_diff(signed, trusted)[0]
        assert contains_no_raw_values(signed, (*PRIVATE_MARKERS, *CONTROL_MARKERS))
        return signed


def test_postgres_state_changes_produce_signed_value_free_evidence(tmp_path: Path) -> None:
    fixture = PostgresFixture()
    signed = _signed_diff(fixture, tmp_path, privacy_key=os.urandom(32))

    serialized = json.dumps(signed, sort_keys=True)
    assert "public.accounts" in serialized
    for marker in (*PRIVATE_MARKERS, *CONTROL_MARKERS):
        assert marker not in serialized

    table = signed["tables"][0]
    assert table["added_bucket"] == "<=1"
    assert table["deleted_bucket"] == "<=1"
    assert table["modified_bucket"] == "<=1"
    assert {entry["change"] for entry in table["changed_identities"]} == {
        "added",
        "deleted",
        "modified",
    }


def test_cleanup_runs_after_coordinator_failure() -> None:
    fixture = PostgresFixture()
    databases = None
    with pytest.raises(RuntimeError, match="deliberate coordinator failure"):
        with fixture.disposable_databases() as created:
            databases = created
            raise RuntimeError("deliberate coordinator failure")
    assert databases is not None
    fixture.cleanup(databases)


def test_cleanup_runs_after_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    fixture = PostgresFixture()
    databases = None

    def fail_with_timeout(_databases: DisposableDatabases) -> None:
        raise TimeoutError("deliberate timeout")

    with pytest.raises(TimeoutError, match="deliberate timeout"):
        with fixture.disposable_databases() as created:
            databases = created
            monkeypatch.setattr(fixture, "mutate_after", fail_with_timeout)
            fixture.mutate_after(created)
    assert databases is not None
    fixture.cleanup(databases)


def test_partial_setup_cleanup_is_idempotent() -> None:
    fixture = PostgresFixture()
    stem = "oxidelift_test_" + "f" * 12
    databases = DisposableDatabases(stem, stem + "_before", stem + "_after")
    fixture.cleanup(databases)
    fixture.cleanup(databases)
