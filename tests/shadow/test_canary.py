from __future__ import annotations

import json
from pathlib import Path

import pytest

from oxidelift.shadow.canary import (
    canary_plan_document,
    verify_canary_plan,
    write_canary_plan,
)
from oxidelift.signing import create_private_key, public_key_info, sign_document


def test_plan_is_inert_and_requires_human_approval(tmp_path: Path) -> None:
    key_path = tmp_path / "key.pem"
    create_private_key(key_path)
    key_id = public_key_info(key_path)["key_id"]
    output = tmp_path / "plan.json"
    plan = write_canary_plan(
        output,
        key_path,
        target="score_batch",
        receipt_sha256="sha256:" + "a" * 64,
        trusted_receipt_key_id=key_id,
    )
    assert plan["automatic_execution"] is False
    assert plan["approval"] == {
        "required": True,
        "approved": False,
        "instructions": plan["approval"]["instructions"],
    }
    ok, message = verify_canary_plan(plan, {key_id})
    assert ok, message


def test_plan_that_claims_automatic_execution_is_rejected(tmp_path: Path) -> None:
    key_path = tmp_path / "key.pem"
    key = create_private_key(key_path)
    document = canary_plan_document(
        target="t",
        receipt_sha256="sha256:" + "a" * 64,
        trusted_receipt_key_id=public_key_info(key_path)["key_id"],
    )
    document["automatic_execution"] = True
    tampered = sign_document(document, key)
    ok, message = verify_canary_plan(tampered)
    assert not ok
    assert "automatic" in message


def test_invalid_steps_are_rejected() -> None:
    with pytest.raises(ValueError, match="steps"):
        canary_plan_document(
            target="t",
            receipt_sha256="sha256:" + "a" * 64,
            trusted_receipt_key_id="sha256:" + "b" * 64,
            steps=(5, 5, 100),
        )


def test_plan_requires_sha256_receipt() -> None:
    with pytest.raises(ValueError, match="receipt_sha256"):
        canary_plan_document(
            target="t",
            receipt_sha256="not-a-digest",
            trusted_receipt_key_id="sha256:" + "b" * 64,
        )
