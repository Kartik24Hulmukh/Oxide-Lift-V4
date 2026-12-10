from __future__ import annotations

import argparse
import json
import math
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from oxidelift import __version__, sandbox
from oxidelift.compiler import build_runner, compile_target
from oxidelift.config import initial_config, load_config
from oxidelift.errors import OxideLiftError
from oxidelift.receipt import verify_artifacts, verify_receipt, write_verification
from oxidelift.refusal import verify_refusal, write_refusal
from oxidelift.shadow import cli as shadow_cli
from oxidelift.signing import create_private_key, public_key_info, validate_key_id
from oxidelift.sync import sync_targets
from oxidelift.util import atomic_write, sha256_file
from oxidelift.verifier import verify
from oxidelift.xray import render_json, render_markdown, render_table, scan


def _path(value: str) -> Path:
    return Path(value).expanduser()


def _json_out(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def _minimum_parity(value: str) -> float:
    try:
        threshold = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("minimum parity must equal 100") from exc
    if not math.isfinite(threshold) or threshold != 100.0:
        raise argparse.ArgumentTypeError("Phase 1 minimum parity must equal 100")
    return threshold


def _minimum_cpu_reduction(value: str) -> float:
    try:
        threshold = float(value)
    except ValueError as exc:
        message = "minimum CPU reduction must be between 40 and 100"
        raise argparse.ArgumentTypeError(message) from exc
    if not math.isfinite(threshold) or not 40.0 <= threshold <= 100.0:
        raise argparse.ArgumentTypeError("minimum CPU reduction must be between 40 and 100")
    return threshold


def cmd_init(args: argparse.Namespace) -> int:
    path = Path("oxidelift.toml") if args.config is None else _path(args.config)
    if path.exists() and not args.force:
        raise OxideLiftError(
            f"configuration already exists: {path}",
            "CONFIG_EXISTS",
            {"path": str(path)},
            2,
        )
    atomic_write(path, initial_config())
    state_dir = path.parent / ".oxidelift"
    state_dir.mkdir(exist_ok=True)
    create_private_key(state_dir / "signing-key.pem")
    print(f"created {path}")
    return 0


def _doctor_command_check(name: str, install_hint: str) -> dict[str, str | None]:
    executable = shutil.which(name)
    if executable is None:
        return {
            "status": "failed",
            "path": None,
            "version": None,
            "message": f"{name} was not found on PATH; {install_hint}",
        }
    try:
        completed = subprocess.run(
            [executable, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=5,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "status": "failed",
            "path": executable,
            "version": None,
            "message": f"{name} could not run --version ({exc}); {install_hint}",
        }
    output = (completed.stdout or "").strip() or (completed.stderr or "").strip()
    version = output.splitlines()
    if not version:
        return {
            "status": "failed",
            "path": executable,
            "version": None,
            "message": f"{name} returned no version information; reinstall {name}",
        }
    return {"status": "ok", "path": executable, "version": version[0], "message": None}


def cmd_doctor(args: argparse.Namespace) -> int:
    python_version = sys.version.split()[0]
    checks: dict[str, Any] = {
        "python": {
            "status": "ok" if sys.version_info >= (3, 11) else "failed",
            "path": sys.executable,
            "version": python_version,
            "message": (
                None
                if sys.version_info >= (3, 11)
                else "Python 3.11 or newer is required; install a supported Python runtime"
            ),
        },
        "cargo": _doctor_command_check("cargo", "install Rust stable from https://rustup.rs"),
        "rustc": _doctor_command_check("rustc", "install Rust stable from https://rustup.rs"),
    }
    if args.runtime == "typescript":
        checks["node"] = _doctor_command_check(
            "node", "install a supported Node.js LTS runtime"
        )
    else:
        checks["node"] = {
            "status": "skipped",
            "path": None,
            "version": None,
            "message": "Node.js is only required for --runtime typescript",
        }

    try:
        decision = sandbox.decide(args.sandbox)
        sandbox_status = (
            "warning" if decision.warning and args.sandbox == "auto" else "ok"
        )
        checks["sandbox"] = {
            "status": sandbox_status,
            "mode": decision.requested,
            "effective": decision.effective,
            "backend": decision.backend,
            "network_isolated": decision.network_isolated,
            "message": decision.warning,
        }
    except OxideLiftError as exc:
        checks["sandbox"] = {
            "status": "failed",
            "mode": args.sandbox,
            "effective": None,
            "backend": None,
            "network_isolated": False,
            "message": str(exc),
        }

    failures = [
        check["message"]
        for check in checks.values()
        if check["status"] == "failed"
    ]
    result = {
        "ok": not failures,
        "version": __version__,
        "runtime": args.runtime,
        "sandbox_mode": args.sandbox,
        "checks": checks,
        "failures": failures,
    }
    _json_out(result)
    return 0 if result["ok"] else 1


def cmd_xray(args: argparse.Namespace) -> int:
    findings = scan(
        _path(args.path),
        profile_path=_path(args.profile) if args.profile else None,
        monthly_compute_usd=args.monthly_compute_usd,
        quick=args.quick,
    )
    if args.top:
        findings = findings[: args.top]
    if args.format == "json":
        print(render_json(findings))
    elif args.format == "markdown":
        print(render_markdown(findings))
    else:
        print(render_table(findings))
    return 0


def _write_refusal_from_error(
    args: argparse.Namespace,
    error: OxideLiftError,
    target: str | None,
) -> None:
    refusal_out = getattr(args, "refusal_out", None)
    signing_key = getattr(args, "signing_key", None)
    if refusal_out and signing_key:
        write_refusal(
            _path(refusal_out),
            _path(signing_key),
            reason_code=error.code,
            message=error.message,
            target=target,
            evidence=error.details,
            requirements={"phase": 1},
        )


def cmd_compile(args: argparse.Namespace) -> int:
    try:
        result = compile_target(
            _path(args.source),
            args.symbol,
            args.runtime,
            _path(args.output),
            check=not args.no_check,
        )
        if args.build_runner:
            runner = build_runner(_path(args.output), release=True)
            payload = result.to_dict()
            payload["runner"] = str(runner)
            _json_out(payload)
        else:
            _json_out(result.to_dict())
        return 0
    except OxideLiftError as exc:
        _write_refusal_from_error(args, exc, args.symbol)
        raise


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        if (args.receipt_out is None) != (args.signing_key is None):
            raise OxideLiftError(
                "--receipt-out and --signing-key must be provided together",
                "RECEIPT_ARGUMENTS_REQUIRED",
                exit_code=2,
            )
        result = verify(
            runtime=args.runtime,
            source=_path(args.source),
            symbol=args.symbol,
            candidate=_path(args.candidate),
            inputs=_path(args.inputs),
            sandbox_mode=args.sandbox,
            timeout_seconds=args.timeout,
            maximum_cases=args.maximum_cases,
        )
        if args.receipt_out and (
            result.sandbox.get("network_isolated") is not True
            or result.sandbox.get("effective") != "isolated"
        ):
            raise OxideLiftError(
                "signed verification receipts require effective network isolation",
                "ISOLATION_REQUIRED",
                result.to_dict(),
                5,
            )
        thresholds = {
            "minimum_parity_pct": args.minimum_parity_pct,
            "minimum_cpu_reduction_pct": args.minimum_cpu_reduction_pct,
        }
        if result.parity_pct < args.minimum_parity_pct:
            raise OxideLiftError(
                "differential parity is below threshold",
                "PARITY_BELOW_THRESHOLD",
                result.to_dict(),
                5,
            )
        if result.cpu_reduction_pct < args.minimum_cpu_reduction_pct:
            raise OxideLiftError(
                "CPU reduction is below threshold",
                "CPU_REDUCTION_BELOW_THRESHOLD",
                result.to_dict(),
                5,
            )
        if args.receipt_out and args.signing_key:
            receipt = write_verification(
                _path(args.receipt_out),
                _path(args.signing_key),
                target=args.symbol,
                source_sha256=sha256_file(_path(args.source)),
                generated_files={"candidate": sha256_file(_path(args.candidate))},
                verification=result.to_dict(),
                thresholds=thresholds,
            )
            _json_out(receipt)
        else:
            _json_out(result.to_dict())
        return 0
    except OxideLiftError as exc:
        _write_refusal_from_error(args, exc, args.symbol)
        raise


def cmd_sync(args: argparse.Namespace) -> int:
    config = load_config(_path(args.config) if args.config else None)
    result = sync_targets(config, args.target or None)
    _json_out(result.to_dict())
    return 0 if result.ok else 5


def cmd_key_show(args: argparse.Namespace) -> int:
    if args.signing_key:
        signing_key = _path(args.signing_key)
    elif args.config:
        signing_key = load_config(_path(args.config)).project.signing_key
    else:
        signing_key = Path(".oxidelift/signing-key.pem")
    try:
        _json_out(public_key_info(signing_key))
    except (OSError, ValueError) as exc:
        raise OxideLiftError(
            f"cannot read signing key: {exc}",
            "SIGNING_KEY_ERROR",
            exit_code=1,
        ) from exc
    return 0


def _load_document(path: str) -> dict[str, Any]:
    value = json.loads(_path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise OxideLiftError("document must be a JSON object", "INVALID_DOCUMENT")
    return value


def _trusted_key_ids(args: argparse.Namespace) -> set[str] | None:
    key_ids = set(args.trusted_key_id)
    supplied = bool(args.trusted_key_id) or args.trusted_keys is not None
    if args.trusted_keys is not None:
        try:
            lines = _path(args.trusted_keys).read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise OxideLiftError(
                f"cannot read trusted keys file: {exc}",
                "TRUSTED_KEYS_ERROR",
                exit_code=1,
            ) from exc
        for line_number, line in enumerate(lines, 1):
            key_id = line.split("#", 1)[0].strip()
            if not key_id:
                continue
            try:
                key_ids.add(validate_key_id(key_id))
            except ValueError as exc:
                raise OxideLiftError(
                    f"invalid trusted key id on line {line_number}: {exc}",
                    "TRUSTED_KEYS_ERROR",
                    exit_code=2,
                ) from exc
    return key_ids if supplied else None


def _verification_output(
    document: dict[str, Any],
    ok: bool,
    message: str,
    trusted_key_ids: set[str] | None,
    *,
    require_trusted: bool,
    signature_verified: bool | None = None,
) -> tuple[dict[str, Any], bool]:
    signature = document.get("signature")
    key_id = signature.get("key_id") if isinstance(signature, dict) else None
    trusted = (
        trusted_key_ids is not None
        and (ok if signature_verified is None else signature_verified)
        and isinstance(key_id, str)
        and key_id in trusted_key_ids
    )
    result: dict[str, Any] = {"ok": ok, "message": message, "trusted": trusted}
    if trusted:
        result["key_id"] = key_id
    elif trusted_key_ids is None:
        result["warning"] = (
            "No trusted key was supplied; the signature only proves document self-consistency."
        )
    if require_trusted and not trusted:
        if ok:
            result["ok"] = False
            result["message"] = "--require-trusted requires a matching trusted key id"
        return result, False
    return result, bool(result["ok"])


def cmd_refusal_verify(args: argparse.Namespace) -> int:
    document = _load_document(args.path)
    trusted_key_ids = _trusted_key_ids(args)
    ok, message = verify_refusal(document, trusted_key_ids)
    result, success = _verification_output(
        document, ok, message, trusted_key_ids, require_trusted=args.require_trusted
    )
    _json_out(result)
    return 0 if success else 1


def cmd_receipt_verify(args: argparse.Namespace) -> int:
    document = _load_document(args.path)
    trusted_key_ids = _trusted_key_ids(args)
    ok, message = verify_receipt(document, trusted_key_ids)
    signature_verified = ok
    if ok and args.artifacts is not None:
        ok, message = verify_artifacts(document, _path(args.artifacts))
    result, success = _verification_output(
        document,
        ok,
        message,
        trusted_key_ids,
        require_trusted=args.require_trusted,
        signature_verified=signature_verified,
    )
    _json_out(result)
    return 0 if success else 1


def _add_trust_arguments(command: argparse.ArgumentParser) -> None:
    command.add_argument(
        "--trusted-key-id",
        action="append",
        type=_trusted_key_id_argument,
        default=[],
    )
    command.add_argument("--trusted-keys")
    command.add_argument("--require-trusted", action="store_true")


def _trusted_key_id_argument(value: str) -> str:
    try:
        return validate_key_id(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="oxidelift")
    parser.add_argument("--version", action="version", version=f"oxidelift {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser("init", help="create oxidelift.toml and a local signing key")
    init.add_argument("--config")
    init.add_argument("--force", action="store_true")
    init.set_defaults(func=cmd_init)

    doctor = subparsers.add_parser("doctor", help="check local toolchain availability")
    doctor.add_argument("--runtime", choices=("python", "typescript"), default="python")
    doctor.add_argument(
        "--sandbox", choices=("required", "auto", "disabled"), default="auto"
    )
    doctor.set_defaults(func=cmd_doctor)

    xray = subparsers.add_parser(
        "xray", help="rank hot-path functions from source and profile data"
    )
    xray.add_argument("path")
    xray.add_argument("--profile")
    xray.add_argument("--monthly-compute-usd", type=float)
    xray.add_argument("--top", type=int)
    xray.add_argument("--format", choices=("table", "json", "markdown"), default="table")
    xray.add_argument(
        "--quick",
        action="store_true",
        help="rank by static batch-kernel evidence when no profile is given; "
        "results are tagged static-estimate and carry no measured savings",
    )
    xray.set_defaults(func=cmd_xray)

    compile_cmd = subparsers.add_parser("compile", help="compile a bounded target to safe Rust")
    compile_cmd.add_argument("--runtime", choices=("python", "typescript"), required=True)
    compile_cmd.add_argument("--source", required=True)
    compile_cmd.add_argument("--symbol", required=True)
    compile_cmd.add_argument("--output", required=True)
    compile_cmd.add_argument("--no-check", action="store_true")
    compile_cmd.add_argument("--build-runner", action="store_true")
    compile_cmd.add_argument("--refusal-out")
    compile_cmd.add_argument("--signing-key")
    compile_cmd.set_defaults(func=cmd_compile)

    verify_cmd = subparsers.add_parser("verify", help="run differential verification")
    verify_cmd.add_argument("--runtime", choices=("python", "typescript"), required=True)
    verify_cmd.add_argument("--source", required=True)
    verify_cmd.add_argument("--symbol", required=True)
    verify_cmd.add_argument("--candidate", required=True)
    verify_cmd.add_argument("--inputs", required=True)
    verify_cmd.add_argument(
        "--sandbox", choices=("required", "auto", "disabled"), default="required"
    )
    verify_cmd.add_argument("--timeout", type=float, default=120.0)
    verify_cmd.add_argument("--maximum-cases", type=int, default=1_000_000)
    verify_cmd.add_argument("--minimum-parity-pct", type=_minimum_parity, default=100.0)
    verify_cmd.add_argument(
        "--minimum-cpu-reduction-pct", type=_minimum_cpu_reduction, default=40.0
    )
    verify_cmd.add_argument("--receipt-out")
    verify_cmd.add_argument("--refusal-out")
    verify_cmd.add_argument("--signing-key")
    verify_cmd.set_defaults(func=cmd_verify)

    sync_cmd = subparsers.add_parser(
        "sync", help="compile, verify, and promote all configured targets"
    )
    sync_cmd.add_argument("--config")
    sync_cmd.add_argument("--target", action="append")
    sync_cmd.set_defaults(func=cmd_sync)

    key = subparsers.add_parser("key", help="signing key operations")
    key_subparsers = key.add_subparsers(dest="key_command", required=True)
    key_show = key_subparsers.add_parser("show", help="show the public signing key")
    key_show.add_argument("--signing-key")
    key_show.add_argument("--config")
    key_show.set_defaults(func=cmd_key_show)

    refusal = subparsers.add_parser("refusal", help="refusal receipt operations")
    refusal_sub = refusal.add_subparsers(dest="refusal_command", required=True)
    refusal_verify = refusal_sub.add_parser("verify", help="verify a refusal receipt")
    refusal_verify.add_argument("path")
    _add_trust_arguments(refusal_verify)
    refusal_verify.set_defaults(func=cmd_refusal_verify)

    receipt = subparsers.add_parser("receipt", help="verification receipt operations")
    receipt_sub = receipt.add_subparsers(dest="receipt_command", required=True)
    receipt_verify = receipt_sub.add_parser("verify", help="verify a verification receipt")
    receipt_verify.add_argument("path")
    _add_trust_arguments(receipt_verify)
    receipt_verify.add_argument("--artifacts")
    receipt_verify.set_defaults(func=cmd_receipt_verify)

    shadow_cli.register(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        command = args.func
        return int(command(args))
    except OxideLiftError as exc:
        error = {
            "ok": False,
            "code": exc.code,
            "message": exc.message,
            "details": exc.details,
        }
        print(json.dumps(error, sort_keys=True), file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
