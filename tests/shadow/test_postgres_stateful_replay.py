"""Opt-in PostgreSQL stateful replay proof.

Skipped unless OXIDELIFT_TEST_DATABASE_URL points at a local PostgreSQL
service. The Stateful Replay E2E workflow provides one.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from oxidelift.errors import VerificationError
from oxidelift.shadow.receipt import verify_replay_receipt, write_replay_receipt
from oxidelift.shadow.replay import ReplayCase, ReplayResult, replay

from .postgres_support import DisposableDatabase, PostgresFixture, PostgresFixtureError

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "tests" / "examples" / "postgres"
REFERENCE = EXAMPLES / "reference_handler.py"
CANDIDATE = EXAMPLES / "candidate_handler.py"
MARKER = "OXIDELIFT_FIXTURE_MARKER_7F3A9D"
HANDLER_ERROR_TEXT = "stateful replay test handler failure"

pytestmark = [
    pytest.mark.postgres,
    pytest.mark.skipif(
        not os.environ.get("OXIDELIFT_TEST_DATABASE_URL"),
        reason="set OXIDELIFT_TEST_DATABASE_URL to run PostgreSQL integration tests",
    ),
]


def _run(
    branch: DisposableDatabase, fixture: PostgresFixture
) -> tuple[ReplayResult, dict[str, int]]:
    transitions = [
        fixture.apply_debit(branch, account_id="acct-001", debit=10),
        fixture.apply_debit(branch, account_id="acct-001", debit=15),
        fixture.apply_debit(branch, account_id="acct-002", debit=25),
    ]
    cases = [case for case, _ in transitions]
    for case, post_balance in transitions:
        request = case.request
        assert request["balance"] - request["debit"] == post_balance
    result = replay(
        reference_source=REFERENCE,
        reference_symbol="handle",
        candidate_source=CANDIDATE,
        candidate_symbol="handle",
        cases=cases,
        sandbox_mode="required",
        timeout_seconds=10,
    )
    return result, fixture.balances(branch)


def _assert_no_marker(text: str) -> None:
    assert MARKER not in text


def test_postgres_stateful_replay_signs_value_free_receipt(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    fixture = PostgresFixture()
    try:
        with fixture.disposable() as branch:
            assert fixture.role_is_limited(branch)
            result, balances = _run(branch, fixture)
            assert result.parity_pct == 100.0
            assert result.cases == result.passed == 3
            assert result.discrepancies == ()
            assert balances == {"acct-001": 75, "acct-002": 50}
            assert result.sandbox["effective"] == "isolated"
            assert result.sandbox["network_isolated"] is True

            receipt_path = tmp_path / "receipt.json"
            document = write_replay_receipt(
                receipt_path,
                tmp_path / "signing-key.pem",
                payload=result.to_dict(),
                reference_source=REFERENCE,
                reference_symbol="handle",
                candidate_source=CANDIDATE,
                candidate_symbol="handle",
            )
            ok, message = verify_replay_receipt(document, {document["signature"]["key_id"]})
            assert ok, message
            _assert_no_marker(receipt_path.read_text(encoding="utf-8"))
            _assert_no_marker(json.dumps(result.to_dict(), sort_keys=True))

            mismatch = replay(
                reference_source=REFERENCE,
                reference_symbol="handle",
                candidate_source=EXAMPLES / "divergent_handler.py",
                candidate_symbol="handle",
                cases=[
                    ReplayCase(
                        request={
                            "account_id": "acct-001",
                            "balance": 20,
                            "debit": 1,
                            "private_value": MARKER,
                        }
                    )
                ],
                sandbox_mode="required",
                timeout_seconds=10,
            )
            assert mismatch.parity_pct == 0.0
            _assert_no_marker(json.dumps(mismatch.to_dict(), sort_keys=True))
            captured = capsys.readouterr()
            _assert_no_marker(captured.out + captured.err)
            _assert_no_marker(caplog.text)
    finally:
        fixture.assert_no_disposable_resources()


def test_postgres_raising_handler_is_a_value_free_mismatch_and_cleans_up(
    capsys: pytest.CaptureFixture[str],
) -> None:
    fixture = PostgresFixture()
    try:
        with fixture.disposable() as branch:
            case, _ = fixture.apply_debit(branch, account_id="acct-001", debit=1)
            result = replay(
                reference_source=REFERENCE,
                reference_symbol="handle",
                candidate_source=EXAMPLES / "failing_handler.py",
                candidate_symbol="handle",
                cases=[case],
                sandbox_mode="required",
                timeout_seconds=10,
            )
            assert result.parity_pct == 0.0
            assert [item.mismatch_class for item in result.discrepancies] == ["outcome-kind"]
            serialized = json.dumps(result.to_dict(), sort_keys=True)
            assert HANDLER_ERROR_TEXT not in serialized
            _assert_no_marker(serialized)
            captured = capsys.readouterr()
            _assert_no_marker(captured.out + captured.err)
    finally:
        fixture.assert_no_disposable_resources()


def test_postgres_unloadable_handler_raises_and_cleans_up() -> None:
    fixture = PostgresFixture()
    try:
        with fixture.disposable() as branch:
            case, _ = fixture.apply_debit(branch, account_id="acct-001", debit=1)
            with pytest.raises(VerificationError, match="worker failed") as error:
                replay(
                    reference_source=REFERENCE,
                    reference_symbol="handle",
                    candidate_source=CANDIDATE,
                    candidate_symbol="does_not_exist",
                    cases=[case],
                    sandbox_mode="required",
                    timeout_seconds=10,
                )
            _assert_no_marker(str(error.value))
    finally:
        fixture.assert_no_disposable_resources()


def test_postgres_stateful_replay_timeout_cleans_up() -> None:
    fixture = PostgresFixture()
    try:
        with fixture.disposable() as branch:
            case, _ = fixture.apply_debit(branch, account_id="acct-001", debit=1)
            with pytest.raises(VerificationError, match="timed out"):
                replay(
                    reference_source=REFERENCE,
                    reference_symbol="handle",
                    candidate_source=EXAMPLES / "slow_handler.py",
                    candidate_symbol="handle",
                    cases=[case],
                    sandbox_mode="required",
                    timeout_seconds=0.5,
                )
    finally:
        fixture.assert_no_disposable_resources()


def test_postgres_stateful_replay_cancellation_cleans_up() -> None:
    fixture = PostgresFixture()
    try:
        with pytest.raises(asyncio.CancelledError), fixture.disposable():
            raise asyncio.CancelledError("coordinator cancelled")
    finally:
        fixture.assert_no_disposable_resources()


def test_postgres_stateful_replay_partial_setup_cleans_up() -> None:
    fixture = PostgresFixture()
    try:
        with pytest.raises(PostgresFixtureError, match="injected"), fixture.disposable(
            fail_after_schema=True
        ):
            pytest.fail("partial setup must not yield a database")
    finally:
        fixture.assert_no_disposable_resources()
