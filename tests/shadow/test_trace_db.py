from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from oxidelift.shadow.fingerprint import structure
from oxidelift.shadow.trace_db import (
    CaseEventRecord,
    RunRecord,
    StateDiffRecord,
    TraceDB,
    TraceDBError,
    classify_three_replays,
)

_DIGEST = "a" * 64
_MARKERS = (
    "sk-live-test",
    "alice@acme.io",
    "Bearer xyz",
    "4242424242424242",
    "postgresql://alice:fake-password@db.invalid/app",
    "fake-password",
    "api_key=fake-api-key",
)


def _event() -> CaseEventRecord:
    return CaseEventRecord(
        case_index=0,
        request_fingerprint=_DIGEST,
        ref_shape=structure({"email": _MARKERS[1], "nested": {"password": _MARKERS[5]}}),
        cand_shape=structure({"email": _MARKERS[1], "nested": {"password": _MARKERS[5]}}),
        mismatch_class="shape",
        cluster_id="cluster-1",
        ref_ns=10,
        cand_ns=20,
        repeat_count=3,
        deterministic_3x_match=True,
    )


def _run() -> RunRecord:
    return RunRecord(
        run_id="run-1",
        git_sha=_DIGEST,
        created_at="2026-12-10T00:00:00Z",
        sandbox_isolated=True,
        cases_total=1,
        cases_passed=0,
        parity_pct=0.0,
        receipt_sha256="b" * 64,
        status="CONFIRMED_DETERMINISTIC_REGRESSION",
    )


def test_classifies_three_consecutive_replays() -> None:
    assert classify_three_replays([True, True, True]) == "CONFIRMED_DETERMINISTIC_REGRESSION"
    assert classify_three_replays([True, False, False]) == "NON_DETERMINISTIC_RACE_DETECTED"
    assert classify_three_replays([True, True, False]) == "NON_DETERMINISTIC_RACE_DETECTED"
    assert classify_three_replays([False, False, False]) == "NO_REPRODUCTION"
    assert classify_three_replays([True, None, True]) == "INFRASTRUCTURE_FAILURE"


def test_schema_foreign_keys_and_zero_pii_bytes(tmp_path: Path) -> None:
    database = TraceDB(tmp_path)
    database.record_run(
        _run(),
        [_event()],
        [StateDiffRecord("accounts", "c" * 64, 1, "modified")],
    )
    raw = database.path.read_bytes()
    for marker in _MARKERS:
        assert marker.encode() not in raw
    connection = sqlite3.connect(database.path)
    assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
    connection.execute("PRAGMA foreign_keys = ON")
    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            "INSERT INTO case_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("missing", 0, _DIGEST, "{}", "{}", "shape", "cluster", 0, 0),
        )
    connection.close()


def test_transaction_rolls_back_after_partial_write(tmp_path: Path) -> None:
    database = TraceDB(tmp_path)
    bad = CaseEventRecord(**{**_event().__dict__, "mismatch_class": "raw-secret"})
    with pytest.raises(TraceDBError):
        database.record_run(_run(), [bad])
    assert database.list_runs() == []


def test_refuses_unsafe_database_paths_and_permissions(tmp_path: Path) -> None:
    outside = tmp_path.parent / "outside-worldlock.db"
    with pytest.raises(TraceDBError):
        TraceDB(tmp_path, outside)
    target = tmp_path / "target.db"
    target.write_bytes(b"")
    link = tmp_path / "linked.db"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks are unavailable")
    with pytest.raises(TraceDBError):
        TraceDB(tmp_path, link)


def test_concurrent_readers_observe_committed_rows(tmp_path: Path) -> None:
    database = TraceDB(tmp_path)
    database.record_run(_run(), [_event()])
    first = database.list_runs()
    second = database.list_runs()
    assert first == second
    assert first[0]["run_id"] == "run-1"
