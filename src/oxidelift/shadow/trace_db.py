"""Zero-PII WorldLock trace storage and deterministic replay evidence."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from oxidelift.shadow.fingerprint import structure_is_value_free
from oxidelift.util import canonical_json, utc_now

SCHEMA_VERSION: Final = 1
MAX_JSON_BYTES: Final = 64 * 1024
MAX_PAGE_SIZE: Final = 100
MAX_ROWS_PER_RUN: Final = 100_000
_DB_MODE: Final = 0o600
_DIGEST: Final = re.compile(r"^(?:sha256:)?[0-9a-f]{64}$")
_IDENTIFIER: Final = re.compile(r"^[A-Za-z0-9_./:{}-]{1,256}$")
_STATUS: Final = frozenset(
    {
        "PASS",
        "CONFIRMED_DETERMINISTIC_REGRESSION",
        "NON_DETERMINISTIC_RACE_DETECTED",
        "NO_REPRODUCTION",
        "INFRASTRUCTURE_FAILURE",
    }
)
_MISMATCH_CLASSES: Final = frozenset(
    {"type", "shape", "error-shape", "missing", "unexpected", "state", "latency"}
)
_STATE_STATUS: Final = frozenset({"unchanged", "added", "deleted", "modified", "unknown"})


class TraceDBError(ValueError):
    """A bounded, value-free trace-store refusal."""


@dataclass(frozen=True, slots=True)
class RunRecord:
    run_id: str
    git_sha: str
    created_at: str
    sandbox_isolated: bool
    cases_total: int
    cases_passed: int
    parity_pct: float
    receipt_sha256: str
    status: str


@dataclass(frozen=True, slots=True)
class CaseEventRecord:
    case_index: int
    request_fingerprint: str
    ref_shape: Mapping[str, Any]
    cand_shape: Mapping[str, Any]
    mismatch_class: str
    cluster_id: str
    ref_ns: int
    cand_ns: int
    repeat_count: int
    deterministic_3x_match: bool


@dataclass(frozen=True, slots=True)
class StateDiffRecord:
    table_name: str
    diff_hmac: str
    row_delta: int
    status: str


def classify_three_replays(matches: Sequence[bool | None]) -> str:
    """Classify exactly three consecutive discrepancy replays.

    ``None`` denotes timeout, cancellation, sandbox or other infrastructure failure.
    """
    if len(matches) != 3:
        raise TraceDBError("replay classification requires exactly three outcomes")
    if any(value is None for value in matches):
        return "INFRASTRUCTURE_FAILURE"
    matched = sum(value is True for value in matches)
    if matched == 3:
        return "CONFIRMED_DETERMINISTIC_REGRESSION"
    if matched in {1, 2}:
        return "NON_DETERMINISTIC_RACE_DETECTED"
    return "NO_REPRODUCTION"


def _bounded_identifier(value: str, what: str) -> str:
    if _IDENTIFIER.fullmatch(value) is None:
        raise TraceDBError(f"{what} is invalid")
    return value


def _digest(value: str, what: str) -> str:
    if _DIGEST.fullmatch(value) is None:
        raise TraceDBError(f"{what} must be a SHA-256 digest")
    return value.removeprefix("sha256:")


def _bounded_int(value: int, what: str, *, maximum: int = MAX_ROWS_PER_RUN) -> int:
    if isinstance(value, bool) or not 0 <= value <= maximum:
        raise TraceDBError(f"{what} is outside the accepted range")
    return value


def _shape_json(value: Mapping[str, Any], what: str) -> str:
    candidate = dict(value)
    if not structure_is_value_free(candidate):
        raise TraceDBError(f"{what} must contain value-free structural evidence")
    encoded = canonical_json(candidate)
    if len(encoded.encode("ascii")) > MAX_JSON_BYTES:
        raise TraceDBError(f"{what} exceeds the accepted size")
    return encoded


def _validate_db_path(repository_root: Path, database_path: Path) -> tuple[Path, Path]:
    root = repository_root.resolve(strict=True)
    if root.is_symlink() or not root.is_dir():
        raise TraceDBError("repository root must be a real directory")
    if not database_path.is_absolute():
        database_path = root / database_path
    parent = database_path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved_parent = parent.resolve(strict=True)
    if resolved_parent != root and root not in resolved_parent.parents:
        raise TraceDBError("database path escapes repository root")
    for entry in (parent, database_path):
        if entry.is_symlink():
            raise TraceDBError("database path may not contain a symlink")
    if database_path.exists():
        mode = database_path.lstat().st_mode
        if not stat.S_ISREG(mode):
            raise TraceDBError("database path must be a regular file")
        if stat.S_IMODE(mode) & 0o077:
            raise TraceDBError("database permissions are unexpectedly broad")
    return root, resolved_parent / database_path.name


class TraceDB:
    """A normalized, bounded, zero-PII SQLite store rooted in a repository."""

    def __init__(self, repository_root: Path, database_path: Path | None = None) -> None:
        relative = Path(".oxidelift/worldlock.db") if database_path is None else database_path
        self.repository_root, self.path = _validate_db_path(repository_root, relative)
        self._create_securely()
        self._migrate()

    def _create_securely(self) -> None:
        if not self.path.exists():
            descriptor = os.open(
                self.path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                _DB_MODE,
            )
            os.close(descriptor)
        if os.name != "nt":
            os.chmod(self.path, _DB_MODE)
        mode = self.path.lstat().st_mode
        if not stat.S_ISREG(mode) or stat.S_IMODE(mode) & 0o077:
            raise TraceDBError("database file is not a private regular file")

    def _connect(self, *, readonly: bool = False) -> sqlite3.Connection:
        if self.path.is_symlink():
            raise TraceDBError("database path may not become a symlink")
        if readonly:
            connection = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=5)
        else:
            connection = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        if not readonly:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
        return connection

    def _migrate(self) -> None:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise TraceDBError("database schema is newer than this OxideLift build")
            if version == 0:
                connection.executescript(
                    """
                    CREATE TABLE runs (
                        run_id TEXT PRIMARY KEY,
                        git_sha TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        sandbox_isolated INTEGER NOT NULL CHECK (sandbox_isolated IN (0, 1)),
                        cases_total INTEGER NOT NULL CHECK (cases_total >= 0),
                        cases_passed INTEGER NOT NULL CHECK (cases_passed >= 0),
                        parity_pct REAL NOT NULL CHECK (parity_pct >= 0 AND parity_pct <= 100),
                        receipt_sha256 TEXT NOT NULL,
                        status TEXT NOT NULL
                    ) STRICT;
                    CREATE TABLE case_events (
                        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
                        case_index INTEGER NOT NULL CHECK (case_index >= 0),
                        request_fingerprint TEXT NOT NULL,
                        ref_shape_json TEXT NOT NULL,
                        cand_shape_json TEXT NOT NULL,
                        mismatch_class TEXT NOT NULL,
                        cluster_id TEXT NOT NULL,
                        ref_ns INTEGER NOT NULL CHECK (ref_ns >= 0),
                        cand_ns INTEGER NOT NULL CHECK (cand_ns >= 0),
                        PRIMARY KEY (run_id, case_index)
                    ) STRICT;
                    CREATE TABLE state_diffs (
                        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
                        table_name TEXT NOT NULL,
                        diff_hmac TEXT NOT NULL,
                        row_delta INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        PRIMARY KEY (run_id, table_name, diff_hmac)
                    ) STRICT;
                    CREATE TABLE replay_verifications (
                        run_id TEXT NOT NULL,
                        case_index INTEGER NOT NULL,
                        repeat_count INTEGER NOT NULL CHECK (repeat_count = 3),
                        deterministic_3x_match INTEGER NOT NULL
                            CHECK (deterministic_3x_match IN (0, 1)),
                        PRIMARY KEY (run_id, case_index),
                        FOREIGN KEY (run_id, case_index)
                            REFERENCES case_events(run_id, case_index) ON DELETE CASCADE
                    ) STRICT;
                    CREATE INDEX runs_created_at_idx ON runs(created_at DESC, run_id DESC);
                    CREATE INDEX case_events_cluster_idx ON case_events(run_id, cluster_id);
                    PRAGMA user_version = 1;
                    """
                )
            connection.execute("COMMIT")
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        finally:
            connection.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.execute("COMMIT")
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        finally:
            connection.close()

    def record_run(
        self,
        run: RunRecord,
        events: Sequence[CaseEventRecord],
        state_diffs: Sequence[StateDiffRecord] = (),
    ) -> None:
        run_id = _bounded_identifier(run.run_id, "run id")
        git_sha = _digest(run.git_sha, "git SHA")
        receipt = _digest(run.receipt_sha256, "receipt digest")
        total = _bounded_int(run.cases_total, "case total")
        passed = _bounded_int(run.cases_passed, "case pass count")
        if passed > total or not 0.0 <= run.parity_pct <= 100.0:
            raise TraceDBError("run counts or parity are inconsistent")
        if run.status not in _STATUS:
            raise TraceDBError("run status is invalid")
        if len(events) > total or len(events) > MAX_ROWS_PER_RUN:
            raise TraceDBError("case event count exceeds the run bound")
        if len(state_diffs) > MAX_ROWS_PER_RUN:
            raise TraceDBError("state diff count exceeds the run bound")
        with self.transaction() as connection:
            connection.execute(
                "INSERT INTO runs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    git_sha,
                    run.created_at or utc_now(),
                    int(run.sandbox_isolated),
                    total,
                    passed,
                    float(run.parity_pct),
                    receipt,
                    run.status,
                ),
            )
            for event in events:
                if event.repeat_count != 3:
                    raise TraceDBError("replay verification repeat count must equal three")
                if event.mismatch_class not in _MISMATCH_CLASSES:
                    raise TraceDBError("mismatch class is invalid")
                connection.execute(
                    "INSERT INTO case_events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        run_id,
                        _bounded_int(event.case_index, "case index"),
                        _digest(event.request_fingerprint, "request fingerprint"),
                        _shape_json(event.ref_shape, "reference shape"),
                        _shape_json(event.cand_shape, "candidate shape"),
                        event.mismatch_class,
                        _bounded_identifier(event.cluster_id, "cluster id"),
                        _bounded_int(event.ref_ns, "reference latency", maximum=10**15),
                        _bounded_int(event.cand_ns, "candidate latency", maximum=10**15),
                    ),
                )
                connection.execute(
                    "INSERT INTO replay_verifications VALUES (?, ?, ?, ?)",
                    (
                        run_id,
                        event.case_index,
                        3,
                        int(event.deterministic_3x_match),
                    ),
                )
            for diff in state_diffs:
                if diff.status not in _STATE_STATUS:
                    raise TraceDBError("state diff status is invalid")
                if not -(10**9) <= diff.row_delta <= 10**9:
                    raise TraceDBError("state row delta exceeds the accepted range")
                connection.execute(
                    "INSERT INTO state_diffs VALUES (?, ?, ?, ?, ?)",
                    (
                        run_id,
                        _bounded_identifier(diff.table_name, "table name"),
                        _digest(diff.diff_hmac, "state diff HMAC"),
                        diff.row_delta,
                        diff.status,
                    ),
                )

    def list_runs(self, *, limit: int = 20, offset: int = 0) -> list[dict[str, Any]]:
        if not 1 <= limit <= MAX_PAGE_SIZE or not 0 <= offset <= 1_000_000:
            raise TraceDBError("pagination is outside the accepted range")
        connection = self._connect(readonly=True)
        try:
            rows = connection.execute(
                """SELECT run_id, git_sha, created_at, sandbox_isolated, cases_total,
                          cases_passed, parity_pct, receipt_sha256, status
                   FROM runs ORDER BY created_at DESC, run_id DESC LIMIT ? OFFSET ?""",
                (limit, offset),
            ).fetchall()
        finally:
            connection.close()
        return [
            {
                **dict(row),
                "sandbox_isolated": bool(row["sandbox_isolated"]),
            }
            for row in rows
        ]

    def query_discrepancy(self, run_id: str, cluster_id: str) -> dict[str, Any] | None:
        run = _bounded_identifier(run_id, "run id")
        cluster = _bounded_identifier(cluster_id, "cluster id")
        connection = self._connect(readonly=True)
        try:
            rows = connection.execute(
                """SELECT case_index, ref_shape_json, cand_shape_json, mismatch_class,
                          cluster_id, ref_ns, cand_ns
                   FROM case_events WHERE run_id = ? AND cluster_id = ?
                   ORDER BY case_index LIMIT 100""",
                (run, cluster),
            ).fetchall()
            diffs = connection.execute(
                """SELECT table_name, diff_hmac, row_delta, status FROM state_diffs
                   WHERE run_id = ? ORDER BY table_name, diff_hmac LIMIT 100""",
                (run,),
            ).fetchall()
        finally:
            connection.close()
        if not rows:
            return None
        first = rows[0]
        return {
            "run_id": run,
            "cluster_id": cluster,
            "mismatch_class": first["mismatch_class"],
            "reference_shape": json.loads(first["ref_shape_json"]),
            "candidate_shape": json.loads(first["cand_shape_json"]),
            "case_count": len(rows),
            "latency_delta_ns": int(first["cand_ns"]) - int(first["ref_ns"]),
            "state_diffs": [dict(row) for row in diffs],
            "violated_invariant": f"reference_candidate_{first['mismatch_class']}_parity",
        }
