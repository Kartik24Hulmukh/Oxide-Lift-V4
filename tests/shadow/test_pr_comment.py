from __future__ import annotations

import json
from pathlib import Path

from oxidelift.shadow.pr_comment import render_pr_diagnosis
from oxidelift.shadow.receipt import replay_receipt_document
from oxidelift.signing import create_private_key, public_key_info, sign_document
from oxidelift.util import canonical_json, sha256_bytes


def _receipt(tmp_path: Path) -> tuple[Path, str]:
    reference = tmp_path / "reference.py"
    candidate = tmp_path / "candidate.py"
    cases = tmp_path / "cases.jsonl"
    reference.write_text("def handle(value): return value\n", encoding="utf-8")
    candidate.write_text("def handle(value): return value\n", encoding="utf-8")
    cases.write_text('{"request":{"safe":true}}\n', encoding="utf-8")
    digest = sha256_bytes((canonical_json({"request": {"safe": True}}) + "\n").encode("ascii"))
    document = replay_receipt_document(
        payload={
            "cases": 1,
            "passed": 0,
            "parity_pct": 0.0,
            "input_sha256": "sha256:" + digest,
            "sandbox": {"effective": "isolated", "network_isolated": True},
            "discrepancies": [],
            "clusters": [],
        },
        reference_source=reference,
        reference_symbol="handle",
        candidate_source=candidate,
        candidate_symbol="handle",
    )
    key = tmp_path / "key.pem"
    create_private_key(key)
    receipt = tmp_path / "receipt.json"
    receipt.write_text(json.dumps(sign_document(document, key)), encoding="utf-8")
    return receipt, public_key_info(key)["key_id"]


def test_comment_is_three_lines_and_receipt_gated(tmp_path: Path) -> None:
    receipt, key_id = _receipt(tmp_path)
    comment = render_pr_diagnosis(
        status="CONFIRMED_DETERMINISTIC_REGRESSION",
        route_or_function="POST:/payments/{opaque}",
        replay_command="oxidelift shadow pr-check reviewed.har --kind har",
        run_id="run-1",
        cluster_id="cluster-1",
        receipt_path=receipt,
        trusted_key_ids={key_id},
    )
    assert comment is not None
    assert len(comment.splitlines()) == 3
    assert "request" not in comment


def test_comment_is_silent_for_races_and_zero_reproduction(tmp_path: Path) -> None:
    receipt, key_id = _receipt(tmp_path)
    for status in ("NON_DETERMINISTIC_RACE_DETECTED", "NO_REPRODUCTION", "INFRASTRUCTURE_FAILURE"):
        assert render_pr_diagnosis(
            status=status,
            route_or_function="handle",
            replay_command="oxidelift shadow pr-check reviewed.har --kind har",
            run_id="run-1",
            cluster_id="cluster-1",
            receipt_path=receipt,
            trusted_key_ids={key_id},
        ) is None
