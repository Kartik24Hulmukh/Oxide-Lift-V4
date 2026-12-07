from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from oxidelift import cli
from oxidelift.compiler import CompileResult
from oxidelift.errors import OxideLiftError, UnsupportedSourceError
from oxidelift.receipt import SCHEMA
from oxidelift.refusal import write_refusal
from oxidelift.signing import create_private_key, public_key_info, sign_document
from oxidelift.verifier import VerificationResult


def test_init_creates_config_and_signing_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert cli.main(["init"]) == 0
    assert (tmp_path / "oxidelift.toml").is_file()
    key = tmp_path / ".oxidelift/signing-key.pem"
    assert key.is_file()
    if os.name != "nt":
        assert key.stat().st_mode & 0o777 == 0o600


def test_init_refuses_to_overwrite_without_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "oxidelift.toml").write_text("keep", encoding="utf-8")
    assert cli.main(["init"]) == 2
    assert (tmp_path / "oxidelift.toml").read_text(encoding="utf-8") == "keep"


def _doctor_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli.shutil, "which", lambda name: f"/usr/bin/{name}")

    def run(command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 0, stdout=f"{command[0]} 1.2.3\n")

    monkeypatch.setattr(cli.subprocess, "run", run)
    monkeypatch.setattr(cli.sandbox, "_bubblewrap_available", lambda: True)


def test_doctor_defaults_to_python_and_auto_sandbox(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _doctor_environment(monkeypatch)
    assert cli.main(["doctor"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is True
    assert result["version"] == cli.__version__
    assert result["checks"]["cargo"]["status"] == "ok"
    assert result["checks"]["rustc"]["status"] == "ok"
    assert result["checks"]["node"]["status"] == "skipped"
    assert result["checks"]["sandbox"]["network_isolated"] is True
    assert result["failures"] == []


def test_doctor_accepts_available_typescript_prerequisites(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _doctor_environment(monkeypatch)
    assert cli.main(["doctor", "--runtime", "typescript", "--sandbox", "required"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["checks"]["node"]["status"] == "ok"
    assert result["checks"]["sandbox"]["network_isolated"] is True


@pytest.mark.parametrize("tool", ["cargo", "rustc"])
def test_doctor_fails_when_rust_tool_is_missing(
    tool: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _doctor_environment(monkeypatch)
    monkeypatch.setattr(
        cli.shutil, "which", lambda name: None if name == tool else f"/usr/bin/{name}"
    )
    assert cli.main(["doctor"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["checks"][tool]["status"] == "failed"
    assert tool in result["checks"][tool]["message"]
    assert result["ok"] is False


@pytest.mark.parametrize("tool", ["cargo", "rustc", "node"])
def test_doctor_fails_when_required_tool_cannot_run(
    tool: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _doctor_environment(monkeypatch)

    def run(command: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if command[0] == f"/usr/bin/{tool}":
            raise OSError("not executable")
        return subprocess.CompletedProcess(command, 0, stdout="tool 1.2.3\n")

    monkeypatch.setattr(cli.subprocess, "run", run)
    args = ["doctor", "--runtime", "typescript"] if tool == "node" else ["doctor"]
    assert cli.main(args) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["checks"][tool]["status"] == "failed"
    assert "could not run" in result["checks"][tool]["message"]


def test_doctor_requires_node_for_typescript(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _doctor_environment(monkeypatch)
    monkeypatch.setattr(
        cli.shutil, "which", lambda name: None if name == "node" else f"/usr/bin/{name}"
    )
    assert cli.main(["doctor", "--runtime", "typescript"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["checks"]["node"]["status"] == "failed"
    assert "Node.js" in result["checks"]["node"]["message"]


def test_doctor_fails_when_required_sandbox_is_unavailable(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _doctor_environment(monkeypatch)
    monkeypatch.setattr(cli.sandbox, "_bubblewrap_available", lambda: False)
    assert cli.main(["doctor", "--sandbox", "required"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["checks"]["sandbox"]["status"] == "failed"
    assert result["checks"]["sandbox"]["network_isolated"] is False
    assert "install bubblewrap" in result["checks"]["sandbox"]["message"]


def test_doctor_auto_sandbox_reports_downgrade_without_failing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _doctor_environment(monkeypatch)
    monkeypatch.setattr(cli.sandbox, "_bubblewrap_available", lambda: False)
    assert cli.main(["doctor", "--sandbox", "auto"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["checks"]["sandbox"]["status"] == "warning"
    assert result["checks"]["sandbox"]["effective"] == "unconfined"
    assert result["ok"] is True


def test_doctor_disabled_sandbox_is_reported(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _doctor_environment(monkeypatch)
    assert cli.main(["doctor", "--sandbox", "disabled"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["checks"]["sandbox"]["effective"] == "disabled"
    assert result["checks"]["sandbox"]["network_isolated"] is False


def test_doctor_rejects_unsupported_python_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _doctor_environment(monkeypatch)
    monkeypatch.setattr(cli.sys, "version_info", (3, 10, 0))
    assert cli.main(["doctor"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["checks"]["python"]["status"] == "failed"
    assert "Python 3.11" in result["checks"]["python"]["message"]


def test_xray_json_lists_source_symbols(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(
        ["xray", "examples/python_hotpath/hotpath.py", "--format", "json"]
    ) == 0
    assert "score_batch" in capsys.readouterr().out


def test_compile_command_serializes_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "source.py"
    source.write_text("", encoding="utf-8")
    result = CompileResult("python", str(source), "target", "out", "crate", "hash", {}, False)
    monkeypatch.setattr(cli, "compile_target", lambda *_args, **_kwargs: result)
    assert (
        cli.main(
            [
                "compile",
                "--runtime",
                "python",
                "--source",
                str(source),
                "--symbol",
                "target",
                "--output",
                str(tmp_path / "out"),
                "--no-check",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["source_sha256"] == "hash"


def test_compile_failure_writes_signed_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / "signing-key.pem"
    create_private_key(key)
    output = tmp_path / "refusal.json"
    monkeypatch.setattr(
        cli,
        "compile_target",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            UnsupportedSourceError("unsupported")
        ),
    )
    assert (
        cli.main(
            [
                "compile",
                "--runtime",
                "python",
                "--source",
                "bad.py",
                "--symbol",
                "bad",
                "--output",
                str(tmp_path / "out"),
                "--refusal-out",
                str(output),
                "--signing-key",
                str(key),
            ]
        )
        == 3
    )
    assert cli.verify_refusal(json.loads(output.read_text(encoding="utf-8")))[0]


def test_verify_receipt_records_source_and_candidate_hashes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "source.py"
    candidate = tmp_path / "runner"
    inputs = tmp_path / "cases.jsonl"
    key = tmp_path / "key.pem"
    receipt = tmp_path / "receipt.json"
    source.write_text("source bytes", encoding="utf-8")
    candidate.write_bytes(b"candidate bytes")
    inputs.write_text('{"args":[]}\n', encoding="utf-8")
    create_private_key(key)
    result = VerificationResult(
        1,
        1,
        100.0,
        100,
        40,
        60.0,
        "sha256:" + "a" * 64,
        {"effective": "isolated", "network_isolated": True},
        None,
    )
    monkeypatch.setattr(cli, "verify", lambda **_kwargs: result)
    assert (
        cli.main(
            [
                "verify",
                "--runtime",
                "python",
                "--source",
                str(source),
                "--symbol",
                "f",
                "--candidate",
                str(candidate),
                "--inputs",
                str(inputs),
                "--sandbox",
                "required",
                "--receipt-out",
                str(receipt),
                "--signing-key",
                str(key),
            ]
        )
        == 0
    )
    document = json.loads(receipt.read_text(encoding="utf-8"))
    assert document["source_sha256"] == cli.sha256_file(source)
    assert document["generated_files"] == {"candidate": cli.sha256_file(candidate)}
    assert cli.verify_receipt(document)[0]
    assert json.loads(capsys.readouterr().out)["disposition"] == "verified"


@pytest.mark.parametrize(
    "receipt_args",
    [["--receipt-out", "receipt.json"], ["--signing-key", "key.pem"]],
)
def test_verify_requires_paired_receipt_and_signing_arguments(
    receipt_args: list[str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "verify", lambda **_kwargs: pytest.fail("verification ran"))
    assert (
        cli.main(
            [
                "verify",
                "--runtime",
                "python",
                "--source",
                "source.py",
                "--symbol",
                "f",
                "--candidate",
                "candidate",
                "--inputs",
                "inputs.jsonl",
                *receipt_args,
            ]
        )
        == 2
    )
    error = json.loads(capsys.readouterr().err)
    assert error["code"] == "RECEIPT_ARGUMENTS_REQUIRED"
    assert "provided together" in error["message"]


def test_verify_does_not_write_signed_receipt_without_network_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "source.py"
    candidate = tmp_path / "runner"
    inputs = tmp_path / "cases.jsonl"
    key = tmp_path / "key.pem"
    receipt = tmp_path / "receipt.json"
    source.write_text("source bytes", encoding="utf-8")
    candidate.write_bytes(b"candidate bytes")
    inputs.write_text('{"args":[]}\n', encoding="utf-8")
    create_private_key(key)
    result = VerificationResult(
        1,
        1,
        100.0,
        100,
        40,
        60.0,
        "input-hash",
        {"effective": "unconfined", "network_isolated": False},
        None,
    )
    monkeypatch.setattr(cli, "verify", lambda **_kwargs: result)

    assert (
        cli.main(
            [
                "verify",
                "--runtime",
                "python",
                "--source",
                str(source),
                "--symbol",
                "f",
                "--candidate",
                str(candidate),
                "--inputs",
                str(inputs),
                "--sandbox",
                "auto",
                "--receipt-out",
                str(receipt),
                "--signing-key",
                str(key),
            ]
        )
        == 5
    )
    error = json.loads(capsys.readouterr().err)
    assert error["code"] == "ISOLATION_REQUIRED"
    assert not receipt.exists()


def test_verify_allows_unisolated_diagnostic_without_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "source.py"
    candidate = tmp_path / "runner"
    inputs = tmp_path / "cases.jsonl"
    source.write_text("source bytes", encoding="utf-8")
    candidate.write_bytes(b"candidate bytes")
    inputs.write_text('{"args":[]}\n', encoding="utf-8")
    result = VerificationResult(
        1,
        1,
        100.0,
        100,
        40,
        60.0,
        "input-hash",
        {"effective": "unconfined", "network_isolated": False},
        None,
    )
    monkeypatch.setattr(cli, "verify", lambda **_kwargs: result)

    assert (
        cli.main(
            [
                "verify",
                "--runtime",
                "python",
                "--source",
                str(source),
                "--symbol",
                "f",
                "--candidate",
                str(candidate),
                "--inputs",
                str(inputs),
                "--sandbox",
                "auto",
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["sandbox"]["network_isolated"] is False


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("--minimum-parity-pct", "99"),
        ("--minimum-parity-pct", "nan"),
        ("--minimum-cpu-reduction-pct", "-100"),
        ("--minimum-cpu-reduction-pct", "39.9"),
        ("--minimum-cpu-reduction-pct", "inf"),
        ("--minimum-cpu-reduction-pct", "101"),
    ],
)
def test_verify_rejects_weakened_or_invalid_thresholds(option: str, value: str) -> None:
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(
            [
                "verify",
                "--runtime",
                "python",
                "--source",
                "s",
                "--symbol",
                "f",
                "--candidate",
                "c",
                "--inputs",
                "i",
                option,
                value,
            ]
        )


def test_verify_accepts_phase_one_thresholds() -> None:
    args = cli.build_parser().parse_args(
        [
            "verify",
            "--runtime",
            "python",
            "--source",
            "s",
            "--symbol",
            "f",
            "--candidate",
            "c",
            "--inputs",
            "i",
            "--minimum-parity-pct",
            "100",
            "--minimum-cpu-reduction-pct",
            "40",
        ]
    )
    assert args.minimum_parity_pct == 100
    assert args.minimum_cpu_reduction_pct == 40


def test_main_formats_pipeline_error(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def raise_error(*_args, **_kwargs):
        raise OxideLiftError("bad", "BAD")

    monkeypatch.setattr(cli, "scan", raise_error)
    assert cli.main(["xray", "source.py"]) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "BAD"


def _signed_receipt(key) -> dict[str, Any]:
    return sign_document(
        {
            "$schema": SCHEMA,
            "disposition": "verified",
            "target": "score",
            "source_sha256": "a" * 64,
            "generated_files": {"src/lib.rs": "b" * 64},
            "verification": {
                "parity_pct": 100.0,
                "cpu_reduction_pct": 50.0,
                "input_sha256": "sha256:" + "c" * 64,
                "sandbox": {"effective": "isolated", "network_isolated": True},
            },
            "thresholds": {
                "minimum_parity_pct": 100.0,
                "minimum_cpu_reduction_pct": 40.0,
            },
        },
        key,
    )


def test_receipt_verify_reports_trust_and_requires_allowlist(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    trusted_path = tmp_path / "trusted.pem"
    create_private_key(trusted_path)
    attacker_key = create_private_key(tmp_path / "attacker.pem")
    path = tmp_path / "receipt.json"
    document = _signed_receipt(attacker_key)
    path.write_text(json.dumps(document), encoding="utf-8")
    trusted_id = public_key_info(trusted_path)["key_id"]
    attacker_id = document["signature"]["key_id"]

    assert cli.main(["receipt", "verify", str(path)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is True
    assert result["trusted"] is False
    assert "warning" in result

    assert cli.main(
        ["receipt", "verify", str(path), "--trusted-key-id", trusted_id]
    ) == 1
    assert json.loads(capsys.readouterr().out)["trusted"] is False

    assert cli.main(["receipt", "verify", str(path), "--require-trusted"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] is False
    assert result["trusted"] is False

    assert cli.main(
        ["receipt", "verify", str(path), "--trusted-key-id", attacker_id]
    ) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["trusted"] is True
    assert result["key_id"] == attacker_id


def test_receipt_verify_loads_trusted_keys_file_and_rejects_malformed_ids(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_path = tmp_path / "key.pem"
    key = create_private_key(key_path)
    document = _signed_receipt(key)
    receipt = tmp_path / "receipt.json"
    receipt.write_text(json.dumps(document), encoding="utf-8")
    keys = tmp_path / "trusted-keys.txt"
    keys.write_text(
        f"# generated signer\n\n{document['signature']['key_id']} # current key\n",
        encoding="utf-8",
    )

    assert cli.main(["receipt", "verify", str(receipt), "--trusted-keys", str(keys)]) == 0
    assert json.loads(capsys.readouterr().out)["trusted"] is True

    with pytest.raises(SystemExit):
        cli.main(["receipt", "verify", str(receipt), "--trusted-key-id", "sha256:bad"])
    capsys.readouterr()
    keys.write_text("sha256:bad\n", encoding="utf-8")
    assert cli.main(["receipt", "verify", str(receipt), "--trusted-keys", str(keys)]) == 2
    assert "line 1" in json.loads(capsys.readouterr().err)["message"]


def test_refusal_verify_enforces_trusted_signer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    receipt = tmp_path / "refusal.json"
    document = write_refusal(
        receipt,
        tmp_path / "key.pem",
        reason_code="UNSUPPORTED_SOURCE",
        message="unsupported",
        target="score",
    )
    trusted_id = document["signature"]["key_id"]

    assert cli.main(["refusal", "verify", str(receipt), "--trusted-key-id", trusted_id]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["trusted"] is True
    assert result["key_id"] == trusted_id
    assert cli.main(
        ["refusal", "verify", str(receipt), "--trusted-key-id", "sha256:" + "0" * 64]
    ) == 1
    assert json.loads(capsys.readouterr().out)["trusted"] is False
    assert cli.main(["refusal", "verify", str(receipt)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["trusted"] is False
    assert "warning" in result


def test_key_show_prints_only_public_key_and_does_not_create_missing_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    key_path = tmp_path / ".oxidelift/signing-key.pem"
    create_private_key(key_path)
    private_pem = key_path.read_text(encoding="utf-8")

    assert cli.main(["key", "show"]) == 0
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result == public_key_info(key_path)
    assert private_pem not in output

    missing_key = tmp_path / "missing.pem"
    assert cli.main(["key", "show", "--signing-key", str(missing_key)]) == 1
    assert not missing_key.exists()
    assert "does not exist" in json.loads(capsys.readouterr().err)["message"]


def test_key_show_uses_signing_key_from_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_path = tmp_path / "custom/key.pem"
    create_private_key(key_path)
    config = tmp_path / "oxidelift.toml"
    config.write_text('[project]\nsigning_key = "custom/key.pem"\n', encoding="utf-8")

    assert cli.main(["key", "show", "--config", str(config)]) == 0
    assert json.loads(capsys.readouterr().out) == public_key_info(key_path)


def test_receipt_verify_checks_artifacts_and_preserves_signer_trust(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key_path = tmp_path / "key.pem"
    key = create_private_key(key_path)
    content = b"generated Rust"
    artifact_dir = tmp_path / "artifacts"
    generated = artifact_dir / "src/lib.rs"
    generated.parent.mkdir(parents=True)
    generated.write_bytes(content)
    document = _signed_receipt(key)
    unsigned = {name: value for name, value in document.items() if name != "signature"}
    unsigned["generated_files"] = {"src/lib.rs": hashlib.sha256(content).hexdigest()}
    document = sign_document(unsigned, key)
    receipt = tmp_path / "receipt.json"
    receipt.write_text(json.dumps(document), encoding="utf-8")
    key_id = document["signature"]["key_id"]
    args = [
        "receipt",
        "verify",
        str(receipt),
        "--trusted-key-id",
        key_id,
        "--artifacts",
        str(artifact_dir),
    ]

    assert cli.main(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["trusted"] is True
    assert result["key_id"] == key_id

    generated.write_bytes(b"tampered")
    assert cli.main(args) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["trusted"] is True
    assert "digest mismatch" in result["message"]
