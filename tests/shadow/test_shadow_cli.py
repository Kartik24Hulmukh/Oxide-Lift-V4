from __future__ import annotations

import json
from pathlib import Path

import pytest

from oxidelift import cli
from oxidelift.shadow.receipt import write_replay_receipt
from oxidelift.signing import create_private_key, public_key_info
from oxidelift.util import canonical_json, sha256_bytes, sha256_file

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


def test_shadow_replay_signed_receipt_binds_both_sources(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from oxidelift.shadow import cli as shadow_cli

    reference = tmp_path / "reference.py"
    candidate = tmp_path / "candidate.py"
    cases = tmp_path / "cases.jsonl"
    reference.write_text("reference source\n", encoding="utf-8")
    candidate.write_text("candidate source\n", encoding="utf-8")
    cases.write_text('{"request":{"safe":true}}\n', encoding="utf-8")
    request = json.loads(cases.read_text(encoding="utf-8"))["request"]
    input_digest = sha256_bytes(
        (canonical_json({"request": request}) + "\n").encode("ascii")
    )
    key = tmp_path / "key.pem"
    receipt = tmp_path / "receipt.json"
    create_private_key(key)

    class _ReplayResult:
        parity_pct = 100.0

        def to_dict(self) -> dict[str, object]:
            return {
                "cases": 1,
                "passed": 1,
                "parity_pct": 100.0,
                "input_sha256": "sha256:" + input_digest,
                "sandbox": {
                    "requested": "required",
                    "effective": "isolated",
                    "backend": "bubblewrap",
                    "network_isolated": True,
                    "warning": None,
                },
            }

    monkeypatch.setattr(shadow_cli, "replay", lambda **kwargs: _ReplayResult())
    assert (
        cli.main(
            [
                "shadow",
                "replay",
                "--reference-source",
                str(reference),
                "--reference-symbol",
                "handle",
                "--candidate-source",
                str(candidate),
                "--candidate-symbol",
                "target",
                "--cases",
                str(cases),
                "--receipt-out",
                str(receipt),
                "--signing-key",
                str(key),
            ]
        )
        == 0
    )
    document = json.loads(capsys.readouterr().out)
    assert document["reference"]["source_sha256"] == sha256_file(reference)
    assert document["candidate"]["source_sha256"] == sha256_file(candidate)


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
            "sandbox": {
                "requested": "required",
                "effective": "isolated",
                "backend": "bubblewrap",
                "network_isolated": True,
                "warning": None,
            },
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


def _phase2_receipt(tmp_path: Path, key: Path) -> tuple[Path, Path, Path, Path]:
    reference = tmp_path / "reference.py"
    candidate = tmp_path / "candidate.py"
    cases = tmp_path / "cases.jsonl"
    reference.write_text("def handle(request): return request\n", encoding="utf-8")
    candidate.write_text("def handle(request): return request\n", encoding="utf-8")
    cases.write_text('{"request":{"safe":true}}\n', encoding="utf-8")
    request = json.loads(cases.read_text(encoding="utf-8"))["request"]
    cases_digest = sha256_bytes(
        (canonical_json({"request": request}) + "\n").encode("ascii")
    )
    receipt = tmp_path / "replay-receipt.json"
    write_replay_receipt(
        receipt,
        key,
        payload={
            "cases": 1,
            "passed": 1,
            "parity_pct": 100.0,
            "input_sha256": "sha256:" + cases_digest,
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
        candidate_symbol="new_target",
    )
    return receipt, reference, candidate, cases


def test_shadow_receipt_verify_checks_trust_and_source_binding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    receipt, reference, candidate, cases = _phase2_receipt(tmp_path, key)
    key_id = public_key_info(key)["key_id"]

    assert (
        cli.main(
            [
                "shadow",
                "receipt",
                "verify",
                str(receipt),
                "--trusted-key-id",
                key_id,
                "--require-trusted",
                "--reference-source",
                str(reference),
                "--candidate-source",
                str(candidate),
                "--cases",
                str(cases),
            ]
        )
        == 0
    )
    verified = json.loads(capsys.readouterr().out)
    assert verified["signature_valid"] is True
    assert verified["trust_valid"] is True
    assert verified["source_binding_valid"] is True

    cases.write_text(cases.read_text(encoding="utf-8") + "{}\n", encoding="utf-8")
    assert (
        cli.main(
            [
                "shadow",
                "receipt",
                "verify",
                str(receipt),
                "--trusted-key-id",
                key_id,
                "--reference-source",
                str(reference),
                "--candidate-source",
                str(candidate),
                "--cases",
                str(cases),
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out)["source_binding_valid"] is False


def test_shadow_receipt_verify_requires_trust_key_and_complete_source_paths(
    tmp_path: Path,
) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    receipt, reference, _, _ = _phase2_receipt(tmp_path, key)

    assert cli.main(["shadow", "receipt", "verify", str(receipt), "--require-trusted"]) == 2
    assert (
        cli.main(
            [
                "shadow",
                "receipt",
                "verify",
                str(receipt),
                "--reference-source",
                str(reference),
            ]
        )
        == 2
    )


def test_canary_plan_accepts_verified_phase2_receipt_with_source_binding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "receipt-key.pem"
    create_private_key(key)
    receipt, reference, candidate, cases = _phase2_receipt(tmp_path, key)
    output = tmp_path / "plan.json"
    plan_key = tmp_path / "plan-key.pem"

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
                str(plan_key),
                "--output",
                str(output),
                "--reference-source",
                str(reference),
                "--candidate-source",
                str(candidate),
                "--cases",
                str(cases),
            ]
        )
        == 0
    )
    plan = json.loads(capsys.readouterr().out)
    assert plan["target"] == "new_target"


def test_canary_plan_rejects_forged_phase2_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "receipt-key.pem"
    attacker = tmp_path / "attacker-key.pem"
    create_private_key(key)
    create_private_key(attacker)
    receipt, _, _, _ = _phase2_receipt(tmp_path, attacker)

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
                str(tmp_path / "plan-key.pem"),
                "--output",
                str(tmp_path / "plan.json"),
            ]
        )
        == 5
    )
    capsys.readouterr()
    assert not (tmp_path / "plan.json").exists()
