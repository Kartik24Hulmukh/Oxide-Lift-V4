from __future__ import annotations

import json
from pathlib import Path

import pytest

from oxidelift import cli
from oxidelift.signing import create_private_key, public_key_info

REFERENCE = "examples/shadow/reference_handler.py"
CANDIDATE = "examples/shadow/candidate_handler.py"
DIVERGENT = "examples/shadow/divergent_handler.py"
CASES = "examples/shadow/cases.jsonl"


def _har(tmp_path: Path) -> Path:
    path = tmp_path / "capture.har"
    path.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "time": 3.0,
                            "request": {
                                "method": "POST",
                                "url": "https://api.test/v1/users/42",
                                "headers": [
                                    {"name": "Content-Type", "value": "application/json"}
                                ],
                                "postData": {"text": '{"password": "hunter2"}'},
                            },
                            "response": {
                                "status": 201,
                                "headers": [],
                                "content": {"text": '{"ok": true}'},
                            },
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    return path


def test_shadow_ingest_writes_value_free_events(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "events.jsonl"
    assert (
        cli.main(
            [
                "shadow",
                "ingest",
                str(_har(tmp_path)),
                "--kind",
                "har",
                "--output",
                str(output),
            ]
        )
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    assert summary["events"] == 1
    assert summary["spool"]["dropped"] == 0
    written = output.read_text(encoding="utf-8")
    assert "hunter2" not in written
    assert "/v1/users/{int}" in written


def test_shadow_ingest_respects_event_budget(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        cli.main(
            [
                "shadow",
                "ingest",
                str(_har(tmp_path)),
                "--kind",
                "har",
                "--max-event-bytes",
                "1",
            ]
        )
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    assert summary["events"] == 0
    assert summary["spool"]["dropped_too_large"] == 1


def test_shadow_ingest_rejects_invalid_budget(tmp_path: Path) -> None:
    assert (
        cli.main(
            ["shadow", "ingest", str(_har(tmp_path)), "--kind", "har", "--max-events", "0"]
        )
        == 2
    )


def test_shadow_replay_passes_and_reports_parity(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert (
        cli.main(
            [
                "shadow",
                "replay",
                "--reference-source",
                REFERENCE,
                "--reference-symbol",
                "handle",
                "--candidate-source",
                CANDIDATE,
                "--candidate-symbol",
                "handle",
                "--cases",
                CASES,
                "--sandbox",
                "disabled",
            ]
        )
        == 0
    )
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is True
    assert result["parity_pct"] == 100.0


def test_shadow_replay_refuses_on_mismatch_and_signs_refusal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    refusal = tmp_path / "refusal.json"
    assert (
        cli.main(
            [
                "shadow",
                "replay",
                "--reference-source",
                REFERENCE,
                "--reference-symbol",
                "handle",
                "--candidate-source",
                DIVERGENT,
                "--candidate-symbol",
                "handle",
                "--cases",
                CASES,
                "--sandbox",
                "disabled",
                "--refusal-out",
                str(refusal),
                "--signing-key",
                str(key),
                "--receipt-out",
                str(tmp_path / "receipt.json"),
            ]
        )
        == 5
    )
    capsys.readouterr()
    document = json.loads(refusal.read_text(encoding="utf-8"))
    ok, _ = cli.verify_refusal(document, {public_key_info(key)["key_id"]})
    assert ok
    assert document["reason"]["code"] == "VERIFICATION_FAILED"
    assert not (tmp_path / "receipt.json").exists()


def test_shadow_replay_refuses_signed_receipt_without_isolation(tmp_path: Path) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    receipt = tmp_path / "receipt.json"
    assert (
        cli.main(
            [
                "shadow",
                "replay",
                "--reference-source",
                REFERENCE,
                "--reference-symbol",
                "handle",
                "--candidate-source",
                CANDIDATE,
                "--candidate-symbol",
                "handle",
                "--cases",
                CASES,
                "--sandbox",
                "disabled",
                "--receipt-out",
                str(receipt),
                "--signing-key",
                str(key),
            ]
        )
        == 5
    )
    assert not receipt.exists()


def test_shadow_replay_requires_paired_receipt_arguments() -> None:
    assert (
        cli.main(
            [
                "shadow",
                "replay",
                "--reference-source",
                REFERENCE,
                "--reference-symbol",
                "handle",
                "--candidate-source",
                CANDIDATE,
                "--candidate-symbol",
                "handle",
                "--cases",
                CASES,
                "--receipt-out",
                "receipt.json",
            ]
        )
        == 2
    )


def test_shadow_replay_rejects_malformed_cases(tmp_path: Path) -> None:
    cases = tmp_path / "cases.jsonl"
    cases.write_text('{"no_request": 1}\n', encoding="utf-8")
    assert (
        cli.main(
            [
                "shadow",
                "replay",
                "--reference-source",
                REFERENCE,
                "--reference-symbol",
                "handle",
                "--candidate-source",
                CANDIDATE,
                "--candidate-symbol",
                "handle",
                "--cases",
                str(cases),
                "--sandbox",
                "disabled",
            ]
        )
        == 2
    )


def _receipt(tmp_path: Path, key: Path) -> Path:
    from oxidelift.receipt import write_verification

    receipt = tmp_path / "receipt.json"
    write_verification(
        receipt,
        key,
        target="score_batch",
        source_sha256="a" * 64,
        generated_files={"src/lib.rs": "b" * 64},
        verification={
            "parity_pct": 100.0,
            "cpu_reduction_pct": 61.0,
            "input_sha256": "sha256:" + "c" * 64,
            "sandbox": {"effective": "isolated", "network_isolated": True},
        },
        thresholds={"minimum_parity_pct": 100.0, "minimum_cpu_reduction_pct": 40.0},
    )
    return receipt


def test_canary_plan_requires_trusted_receipt_and_stays_inert(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    receipt = _receipt(tmp_path, key)
    key_id = public_key_info(key)["key_id"]
    plan = tmp_path / "plan.json"

    assert (
        cli.main(
            [
                "shadow",
                "canary",
                "plan",
                "--receipt",
                str(receipt),
                "--trusted-key-id",
                "sha256:" + "0" * 64,
                "--signing-key",
                str(key),
                "--output",
                str(plan),
            ]
        )
        == 5
    )
    capsys.readouterr()
    assert not plan.exists()

    assert (
        cli.main(
            [
                "shadow",
                "canary",
                "plan",
                "--receipt",
                str(receipt),
                "--trusted-key-id",
                key_id,
                "--signing-key",
                str(key),
                "--output",
                str(plan),
            ]
        )
        == 0
    )
    document = json.loads(capsys.readouterr().out)
    assert document["automatic_execution"] is False
    assert document["approval"]["approved"] is False

    assert cli.main(["shadow", "canary", "verify", str(plan), "--trusted-key-id", key_id]) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified["ok"] is True
    assert verified["automatic_execution"] is False


def test_canary_plan_rejects_bad_steps(tmp_path: Path) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    receipt = _receipt(tmp_path, key)
    assert (
        cli.main(
            [
                "shadow",
                "canary",
                "plan",
                "--receipt",
                str(receipt),
                "--trusted-key-id",
                public_key_info(key)["key_id"],
                "--signing-key",
                str(key),
                "--output",
                str(tmp_path / "plan.json"),
                "--steps",
                "10,90",
            ]
        )
        == 2
    )
