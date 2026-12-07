from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

import oxidelift.sync as sync_module
from oxidelift.compiler import CompileResult
from oxidelift.config import Config, ProjectSettings, TargetSettings
from oxidelift.refusal import verify_refusal
from oxidelift.signing import create_private_key
from oxidelift.sync import _promote_transaction, sync_targets
from oxidelift.verifier import VerificationResult


def _config(tmp_path: Path) -> Config:
    source = tmp_path / "source.py"
    inputs = tmp_path / "cases.jsonl"
    source.write_text("def f(value: int) -> int:\n    return value\n", encoding="utf-8")
    inputs.write_text('{"args":[1]}\n', encoding="utf-8")
    state = tmp_path / ".oxidelift"
    key = state / "signing-key.pem"
    create_private_key(key)
    target = TargetSettings(
        "target",
        "python",
        source,
        "f",
        inputs,
        state / "generated/target",
        sandbox="required",
    )
    return Config(ProjectSettings(tmp_path, state, key), (target,))


def _patch_pipeline(
    monkeypatch: pytest.MonkeyPatch,
    cpu_reduction: float = 50.0,
    sandbox: dict[str, object] | None = None,
) -> None:
    def compile_target(source, symbol, runtime, output, *, check):
        output.mkdir(parents=True)
        (output / "lib.rs").write_text("safe", encoding="utf-8")
        return CompileResult(
            runtime,
            str(source),
            symbol,
            str(output),
            "crate",
            "a" * 64,
            {"src/lib.rs": "b" * 64},
            check,
        )

    monkeypatch.setattr(sync_module, "compile_target", compile_target)
    monkeypatch.setattr(sync_module, "build_runner", lambda output, release: output / "runner")
    monkeypatch.setattr(
        sync_module,
        "verify",
        lambda **_kwargs: VerificationResult(
            1,
            1,
            100.0,
            100,
            50,
            cpu_reduction,
            "sha256:" + "c" * 64,
            sandbox
            or {"effective": "isolated", "network_isolated": True},
            None,
        ),
    )


def test_sync_promotes_only_a_passing_verified_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path)
    _patch_pipeline(monkeypatch)
    result = sync_targets(config)
    output = config.targets[0].output
    receipt = config.project.state_dir / "receipts/target.receipt.json"
    assert result.ok
    assert result.results[0].disposition == "verified"
    assert (output / "lib.rs").read_text(encoding="utf-8") == "safe"
    assert json.loads(receipt.read_text(encoding="utf-8"))["source_sha256"] == "a" * 64
    assert (config.project.state_dir / "sync-summary.json").is_file()
    assert not (config.project.state_dir / "refusals/target.refusal.json").exists()


def test_sync_refusal_preserves_previous_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path)
    _patch_pipeline(monkeypatch, cpu_reduction=39.0)
    output = config.targets[0].output
    output.mkdir(parents=True)
    (output / "previous.txt").write_text("last passing output", encoding="utf-8")
    result = sync_targets(config)
    refusal = config.project.state_dir / "refusals/target.refusal.json"
    assert not result.ok
    assert result.results[0].disposition == "refused"
    assert (output / "previous.txt").read_text(encoding="utf-8") == "last passing output"
    assert verify_refusal(json.loads(refusal.read_text(encoding="utf-8")))[0]


def test_sync_refuses_unrequired_programmatic_target_before_compile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path)
    target = replace(config.targets[0], sandbox="disabled")
    config = replace(config, targets=(target,))
    _patch_pipeline(monkeypatch)
    monkeypatch.setattr(
        sync_module, "compile_target", lambda *_args, **_kwargs: pytest.fail("compiled target")
    )
    output = target.output
    output.mkdir(parents=True)
    (output / "previous.txt").write_text("last passing output", encoding="utf-8")
    receipt = config.project.state_dir / "receipts/target.receipt.json"
    receipt.parent.mkdir(parents=True, exist_ok=True)
    receipt.write_text("last passing receipt", encoding="utf-8")

    result = sync_targets(config)

    refusal = json.loads(
        (config.project.state_dir / "refusals/target.refusal.json").read_text(encoding="utf-8")
    )
    assert not result.ok
    assert result.results[0].compile is None
    assert refusal["reason"]["code"] == "SANDBOX_UNAVAILABLE"
    assert verify_refusal(refusal)[0]
    assert (output / "previous.txt").read_text(encoding="utf-8") == "last passing output"
    assert receipt.read_text(encoding="utf-8") == "last passing receipt"


@pytest.mark.parametrize(
    "sandbox",
    [
        {"effective": "unconfined", "network_isolated": False},
        {"effective": "unconfined", "network_isolated": True},
        {"effective": "isolated", "network_isolated": 1},
    ],
)
def test_sync_refuses_unisolated_verification_and_preserves_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sandbox: dict[str, object]
) -> None:
    config = _config(tmp_path)
    _patch_pipeline(monkeypatch, sandbox=sandbox)
    output = config.targets[0].output
    output.mkdir(parents=True)
    (output / "previous.txt").write_text("last passing output", encoding="utf-8")
    receipt = config.project.state_dir / "receipts/target.receipt.json"
    receipt.parent.mkdir(parents=True, exist_ok=True)
    receipt.write_text("last passing receipt", encoding="utf-8")

    result = sync_targets(config)

    refusal = json.loads(
        (config.project.state_dir / "refusals/target.refusal.json").read_text(encoding="utf-8")
    )
    assert not result.ok
    assert result.results[0].verification is not None
    assert refusal["reason"]["code"] == "SANDBOX_UNAVAILABLE"
    assert verify_refusal(refusal)[0]
    assert (output / "previous.txt").read_text(encoding="utf-8") == "last passing output"
    assert receipt.read_text(encoding="utf-8") == "last passing receipt"


def test_promotion_rolls_back_both_outputs_on_second_rename_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "generated"
    receipt = tmp_path / "receipt.json"
    staged_output = tmp_path / "staging/generated"
    staged_receipt = tmp_path / "staging/receipt.json"
    output.mkdir()
    staged_output.mkdir(parents=True)
    (output / "old.txt").write_text("old", encoding="utf-8")
    (staged_output / "new.txt").write_text("new", encoding="utf-8")
    receipt.write_text("old receipt", encoding="utf-8")
    staged_receipt.write_text("new receipt", encoding="utf-8")
    original_rename = Path.rename

    def fail_receipt_promotion(path: Path, target: Path):
        if path == staged_receipt and target == receipt:
            raise OSError("promotion interrupted")
        return original_rename(path, target)

    monkeypatch.setattr(Path, "rename", fail_receipt_promotion)
    with pytest.raises(OSError, match="promotion interrupted"):
        _promote_transaction(staged_output, output, staged_receipt, receipt)
    assert (output / "old.txt").read_text(encoding="utf-8") == "old"
    assert receipt.read_text(encoding="utf-8") == "old receipt"
