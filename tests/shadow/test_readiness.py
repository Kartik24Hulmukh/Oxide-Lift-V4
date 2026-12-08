from __future__ import annotations

from pathlib import Path

import pytest

from oxidelift.shadow.canary import canary_plan_document
from oxidelift.shadow.readiness import (
    parity_readiness_document,
    render_static_html,
    validate_parity_readiness,
    verify_parity_readiness,
    write_parity_readiness,
)
from oxidelift.signing import create_private_key, public_key_info, sign_document
from oxidelift.util import canonical_json, sha256_bytes


def _receipt(key_path: Path, *, created_at: str = "2026-01-01T00:00:00Z") -> dict[str, object]:
    key = create_private_key(key_path)
    return sign_document(
        {
            "$schema": "https://oxidelift.dev/schemas/shadow-replay/v1",
            "created_at": created_at,
            "disposition": "verified",
            "reference": {"symbol": "handler", "source_sha256": "a" * 64},
            "candidate": {"symbol": "handler", "source_sha256": "b" * 64},
            "thresholds": {"minimum_parity_pct": 100.0},
            "replay": {
                "cases": 8,
                "passed": 8,
                "parity_pct": 100.0,
                "input_sha256": "sha256:" + "c" * 64,
                "sandbox": {
                    "requested": "required",
                    "effective": "isolated",
                    "backend": "test",
                    "network_isolated": True,
                    "warning": None,
                },
            },
        },
        key,
    )


def _digest(document: dict[str, object]) -> str:
    return "sha256:" + sha256_bytes(canonical_json(document).encode("ascii"))


def _inputs(
    tmp_path: Path, *, target: str = "score_batch"
) -> tuple[dict[str, object], str, dict[str, object], str]:
    receipt_key = tmp_path / "receipt.pem"
    plan_key_path = tmp_path / "plan.pem"
    receipt = _receipt(receipt_key)
    plan_key = create_private_key(plan_key_path)
    plan = sign_document(
        canary_plan_document(
            target=target,
            receipt_sha256=_digest(receipt),
            trusted_receipt_key_id=public_key_info(receipt_key)["key_id"],
        ),
        plan_key,
    )
    return (
        receipt,
        public_key_info(receipt_key)["key_id"],
        plan,
        public_key_info(plan_key_path)["key_id"],
    )


def test_builds_signed_report_from_trusted_bound_evidence(tmp_path: Path) -> None:
    receipt, receipt_key_id, plan, plan_key_id = _inputs(tmp_path)
    report_key = tmp_path / "report.pem"
    output = tmp_path / "report.json"
    report = write_parity_readiness(
        output,
        report_key,
        replay_receipts=[receipt],
        trusted_receipt_key_ids={receipt_key_id},
        canary_plan=plan,
        trusted_plan_key_ids={plan_key_id},
    )
    valid, message = verify_parity_readiness(
        report, {public_key_info(report_key)["key_id"]}
    )
    assert valid, message
    assert report["disposition"] == "human-approval-required"
    assert report["summary"] == {
        "verified_runs": 1,
        "total_cases": 8,
        "minimum_parity_pct": 100.0,
        "discrepancies": 0,
    }
    assert report["canary"]["automatic_execution"] is False
    assert report["canary"]["approval_recorded"] is False
    assert output.is_file()


def test_refuses_untrusted_or_tampered_receipt(tmp_path: Path) -> None:
    receipt, _, plan, plan_key_id = _inputs(tmp_path)
    with pytest.raises(ValueError, match="unverified replay receipt"):
        parity_readiness_document(
            replay_receipts=[receipt],
            trusted_receipt_key_ids={"sha256:" + "0" * 64},
            canary_plan=plan,
            trusted_plan_key_ids={plan_key_id},
        )
    tampered = dict(receipt)
    tampered["created_at"] = "tampered"
    signature = receipt.get("signature")
    assert isinstance(signature, dict)
    with pytest.raises(ValueError, match="unverified replay receipt"):
        parity_readiness_document(
            replay_receipts=[tampered],
            trusted_receipt_key_ids={signature["key_id"]},
            canary_plan=plan,
            trusted_plan_key_ids={plan_key_id},
        )


def test_refuses_unbound_canary_plan(tmp_path: Path) -> None:
    receipt, receipt_key_id, plan, plan_key_id = _inputs(tmp_path)
    plan_key = create_private_key(tmp_path / "plan.pem")
    rebound = dict(plan)
    rebound["receipt_sha256"] = "sha256:" + "d" * 64
    rebound = sign_document(rebound, plan_key)
    with pytest.raises(ValueError, match="not bound"):
        parity_readiness_document(
            replay_receipts=[receipt],
            trusted_receipt_key_ids={receipt_key_id},
            canary_plan=rebound,
            trusted_plan_key_ids={plan_key_id},
        )


def test_refuses_empty_and_duplicate_receipts(tmp_path: Path) -> None:
    receipt, receipt_key_id, plan, plan_key_id = _inputs(tmp_path)
    with pytest.raises(ValueError, match="at least one"):
        parity_readiness_document(
            replay_receipts=[],
            trusted_receipt_key_ids={receipt_key_id},
            canary_plan=plan,
            trusted_plan_key_ids={plan_key_id},
        )
    with pytest.raises(ValueError, match="duplicate"):
        parity_readiness_document(
            replay_receipts=[receipt, receipt],
            trusted_receipt_key_ids={receipt_key_id},
            canary_plan=plan,
            trusted_plan_key_ids={plan_key_id},
        )


def test_verifier_rejects_execution_or_recorded_approval(tmp_path: Path) -> None:
    receipt, receipt_key_id, plan, plan_key_id = _inputs(tmp_path)
    document = parity_readiness_document(
        replay_receipts=[receipt],
        trusted_receipt_key_ids={receipt_key_id},
        canary_plan=plan,
        trusted_plan_key_ids={plan_key_id},
    )
    key = create_private_key(tmp_path / "report.pem")
    document["canary"]["automatic_execution"] = True
    valid, message = validate_parity_readiness(sign_document(document, key))
    assert not valid
    assert "inert" in message
    document["canary"]["automatic_execution"] = False
    document["canary"]["approval_recorded"] = True
    valid, message = validate_parity_readiness(sign_document(document, key))
    assert not valid
    assert "human-gated" in message


def test_static_html_is_passive_prominent_and_escapes_target(tmp_path: Path) -> None:
    receipt, receipt_key_id, plan, plan_key_id = _inputs(
        tmp_path, target='<script>alert("x")</script>'
    )
    report_key = tmp_path / "report.pem"
    report = write_parity_readiness(
        tmp_path / "report.json",
        report_key,
        replay_receipts=[receipt],
        trusted_receipt_key_ids={receipt_key_id},
        canary_plan=plan,
        trusted_plan_key_ids={plan_key_id},
    )
    page = render_static_html(report, {public_key_info(report_key)["key_id"]})
    assert "HUMAN APPROVAL REQUIRED" in page
    assert "Automatic execution: disabled" in page
    assert "<script>" not in page
    assert "&lt;script&gt;" in page
    assert "<script src=" not in page


def test_static_html_refuses_unsigned_report(tmp_path: Path) -> None:
    receipt, receipt_key_id, plan, plan_key_id = _inputs(tmp_path)
    unsigned = parity_readiness_document(
        replay_receipts=[receipt],
        trusted_receipt_key_ids={receipt_key_id},
        canary_plan=plan,
        trusted_plan_key_ids={plan_key_id},
    )
    with pytest.raises(ValueError, match="unverified"):
        render_static_html(unsigned)
