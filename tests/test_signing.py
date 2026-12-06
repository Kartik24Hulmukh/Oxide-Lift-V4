from __future__ import annotations

import json
from pathlib import Path

from oxidelift.refusal import verify_refusal, write_refusal


def test_refusal_signature_verifies_and_detects_tampering(tmp_path: Path) -> None:
    key = tmp_path / "key.pem"
    receipt = tmp_path / "refusal.json"
    document = write_refusal(
        receipt,
        key,
        reason_code="UNSUPPORTED_SOURCE",
        message="unsupported",
        target="f",
        evidence={"password": "secret", "line": 1},
        requirements={"phase": 1},
    )
    assert document["evidence"]["password"] == "<redacted>"  # noqa: S105
    ok, _ = verify_refusal(json.loads(receipt.read_text(encoding="utf-8")))
    assert ok
    document["reason"]["message"] = "changed"
    ok, _ = verify_refusal(document)
    assert not ok
