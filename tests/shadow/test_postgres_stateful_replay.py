from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest

from oxidelift.errors import VerificationError
from oxidelift.shadow.receipt import verify_replay_receipt, write_replay_receipt
from oxidelift.shadow.replay import ReplayCase, ReplayResult, replay
from oxidelift.signing import verify_document

from .postgres_support import DisposableDatabase, PostgresFixture

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "tests" / "examples" / "postgres"
REFERENCE = EXAMPLES / "reference_handler.py"
CANDIDATE = EXAMPLES / "candidate_handler.py"
MARKER = "OXIDELIFT_TEST_MARKER_SECRET_7F3A9D"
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
    expected_balances = {
        case.request["account_id"]: post_balance for case, post_balance in transitions
    }
    result = replay(
        reference_source=REFERENCE,
        reference_symbol="handle",
        candidate_source=CANDIDATE,
        candidate_symbol="handle",
        cases=cases,
        sandbox_mode="required",
        timeout_seconds=10,
    )
    balances = fixture.balances(branch)
    assert balances == expected_balances
    return result, balances


def test_postgres_stateful_replay_signs_value_free_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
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
            receipt = receipt_path.read_text(encoding="utf-8")
            assert verify_document(document)[0]
            assert verify_replay_receipt(
                document, {document["signature"]["key_id"]}
            )[0]
            assert MARKER not in receipt
            assert MARKER not in json.dumps(result.to_dict(), sort_keys=True)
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
            discrepancy_json = json.dumps(mismatch.to_dict(), sort_keys=True)
            assert mismatch.parity_pct == 0.0
            assert MARKER not in discrepancy_json
            captured = capsys.readouterr()
            assert MARKER not in captured.out + captured.err
            assert MARKER not in caplog.text
    finally:
        fixture.assert_no_disposable_resources()


def test_postgres_stateful_replay_handler_failure_cleans_up(
    capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    fixture = PostgresFixture()
    try:
        with fixture.disposable() as branch:
            cases = [fixture.apply_debit(branch, account_id="acct-001", debit=1)]
            with pytest.raises(VerificationError) as error:
                replay(
                    reference_source=REFERENCE,
                    reference_symbol="handle",
                    candidate_source=EXAMPLES / "failing_handler.py",
                    candidate_symbol="handle",
                    cases=cases,
                    sandbox_mode="required",
                    timeout_seconds=10,
                )
            assert MARKER not in str(error.value)
            captured = capsys.readouterr()
            assert MARKER not in captured.out + captured.err
            assert MARKER not in caplog.text
    finally:
        fixture.assert_no_disposable_resources()


def test_postgres_stateful_replay_timeout_cleans_up(
    capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> None:
    fixture = PostgresFixture()
    try:
        with fixture.disposable() as branch:
            cases = [fixture.apply_debit(branch, account_id="acct-001", debit=1)]
            with pytest.raises(VerificationError, match="timed out") as error:
                replay(
                    reference_source=REFERENCE,
                    reference_symbol="handle",
                    candidate_source=EXAMPLES / "slow_handler.py",
                    candidate_symbol="handle",
                    cases=cases,
                    sandbox_mode="required",
                    timeout_seconds=0.1,
                )
            assert MARKER not in str(error.value)
            captured = capsys.readouterr()
            assert MARKER not in captured.out + captured.err
            assert MARKER not in caplog.text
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
        with pytest.raises(RuntimeError, match="injected"), fixture.disposable(
            fail_after_schema=True
        ):
            pytest.fail("partial setup should not yield a database")
    finally:
        fixture.assert_no_disposable_resources()
