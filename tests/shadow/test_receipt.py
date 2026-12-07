from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from oxidelift.shadow.receipt import (
    SCHEMA,
    replay_receipt_document,
    validate_replay_receipt,
    verify_replay_receipt,
    verify_replay_sources,
)
from oxidelift.signing import create_private_key, sign_document
from oxidelift.util import canonical_json, sha256_bytes


def _paths(tmp_path: Path) -> tuple[Path, Path, Path]:
    reference = tmp_path / "reference.py"
    candidate = tmp_path / "candidate.py"
    cases = tmp_path / "cases.jsonl"
    reference.write_text("def handle(request): return request\n", encoding="utf-8")
    candidate.write_text("def handle(request): return request\n", encoding="utf-8")
    cases.write_text('{"request":{"safe":true}}\n', encoding="utf-8")
    return reference, candidate, cases


def _document(tmp_path: Path) -> dict[str, Any]:
    reference, candidate, cases = _paths(tmp_path)
    row = json.loads(cases.read_text(encoding="utf-8"))
    digest = sha256_bytes((canonical_json({"request": row["request"]}) + "\n").encode("ascii"))
    return replay_receipt_document(
        payload={
            "cases": 1,
            "passed": 1,
            "parity_pct": 100.0,
            "input_sha256": "sha256:" + digest,
            "sandbox": {
                "requested": "required",
                "effective": "isolated",
                "backend": "bubblewrap",
                "network_isolated": True,
                "warning": None,
            },
        },
        reference_source=reference,
        reference_symbol="handle",
        candidate_source=candidate,
        candidate_symbol="handle",
    )


def test_trusted_replay_receipt_and_source_binding(tmp_path: Path) -> None:
    key_path = tmp_path / "signing-key.pem"
    key = create_private_key(key_path)
    document = sign_document(_document(tmp_path), key)
    reference, candidate, cases = _paths(tmp_path)

    assert document["$schema"] == SCHEMA
    assert verify_replay_receipt(document)[0]
    assert verify_replay_receipt(document, {document["signature"]["key_id"]})[0]
    assert verify_replay_sources(
        document,
        reference_source=reference,
        candidate_source=candidate,
        cases=cases,
    )[0]
    assert not verify_replay_receipt(document, {"sha256:" + "0" * 64})[0]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("parity_pct", float("nan")),
        ("parity_pct", float("inf")),
        ("cases", True),
        ("passed", 0),
        ("input_sha256", "sha256:invalid"),
    ],
)
def test_replay_receipt_rejects_malformed_values(
    tmp_path: Path, field: str, value: Any
) -> None:
    document = _document(tmp_path)
    document["replay"][field] = value
    ok, _ = validate_replay_receipt(document)
    assert not ok


def test_replay_receipt_rejects_untrusted_signature_and_unisolated_sandbox(
    tmp_path: Path,
) -> None:
    trusted_key = create_private_key(tmp_path / "trusted.pem")
    attacker_key = create_private_key(tmp_path / "attacker.pem")
    forged = sign_document(_document(tmp_path), attacker_key)
    assert not verify_replay_receipt(forged, {"sha256:" + "0" * 64})[0]

    malformed = _document(tmp_path)
    malformed["replay"]["sandbox"] = {
        "effective": "unconfined",
        "network_isolated": False,
    }
    assert not verify_replay_receipt(sign_document(malformed, trusted_key))[0]


@pytest.mark.parametrize("artifact", ["reference", "candidate", "cases"])
def test_replay_source_binding_detects_tampering(tmp_path: Path, artifact: str) -> None:
    document = _document(tmp_path)
    reference, candidate, cases = _paths(tmp_path)
    path = {"reference": reference, "candidate": candidate, "cases": cases}[artifact]
    path.write_text(path.read_text(encoding="utf-8") + "tampered\n", encoding="utf-8")

    ok, _ = verify_replay_sources(
        document,
        reference_source=reference,
        candidate_source=candidate,
        cases=cases,
    )
    assert not ok
