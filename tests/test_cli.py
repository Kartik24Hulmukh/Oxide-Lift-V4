from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from oxidelift import cli
from oxidelift.compiler import CompileResult
from oxidelift.errors import OxideLiftError, UnsupportedSourceError
from oxidelift.signing import create_private_key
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


def test_doctor_reports_missing_cargo(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli.shutil, "which", lambda _name: None)
    assert cli.main(["doctor"]) == 1
    assert json.loads(capsys.readouterr().out)["checks"]["cargo"] == "missing"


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
    result = VerificationResult(1, 1, 100.0, 100, 40, 60.0, "input-hash", {}, None)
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
                "disabled",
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
