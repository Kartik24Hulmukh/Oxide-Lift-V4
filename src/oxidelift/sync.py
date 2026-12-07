from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from oxidelift.compiler import CompileResult, build_runner, compile_target
from oxidelift.config import Config, TargetSettings, select_targets
from oxidelift.errors import OxideLiftError
from oxidelift.receipt import write_verification
from oxidelift.refusal import write_refusal
from oxidelift.util import atomic_write, canonical_json, stable_digest, utc_now
from oxidelift.verifier import VerificationResult, verify


@dataclass(frozen=True, slots=True)
class TargetSyncResult:
    name: str
    disposition: str
    compile: dict[str, Any] | None
    verification: dict[str, Any] | None
    receipt: str | None
    refusal: str | None
    message: str


@dataclass(frozen=True, slots=True)
class SyncResult:
    created_at: str
    selected_targets: tuple[str, ...]
    results: tuple[TargetSyncResult, ...]

    @property
    def ok(self) -> bool:
        return all(item.disposition == "verified" for item in self.results)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def target_fingerprint(target: TargetSettings) -> str:
    parts = [
        target.name,
        target.runtime,
        str(target.source),
        target.symbol,
        str(target.inputs),
        canonical_json(
            {
                "minimum_cpu_reduction_pct": target.minimum_cpu_reduction_pct,
                "minimum_parity_pct": target.minimum_parity_pct,
                "sandbox": target.sandbox,
            }
        ),
    ]
    for path in (target.source, target.inputs, target.profile):
        if path and path.is_file():
            parts.append(path.read_text(encoding="utf-8", errors="replace"))
    return stable_digest(parts)


def _promote_transaction(
    staged_output: Path, output: Path, staged_receipt: Path, receipt: Path
) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    receipt.parent.mkdir(parents=True, exist_ok=True)
    output_backup = output.with_name(f".{output.name}.transaction-backup")
    receipt_backup = receipt.with_name(f".{receipt.name}.transaction-backup")
    for backup in (output_backup, receipt_backup):
        if backup.is_dir():
            shutil.rmtree(backup)
        else:
            backup.unlink(missing_ok=True)
    output_existed = output.exists()
    receipt_existed = receipt.exists()
    if output_existed:
        output.rename(output_backup)
    if receipt_existed:
        receipt.rename(receipt_backup)
    try:
        staged_output.rename(output)
        staged_receipt.rename(receipt)
    except BaseException:
        if output.is_dir():
            shutil.rmtree(output)
        else:
            output.unlink(missing_ok=True)
        receipt.unlink(missing_ok=True)
        if output_existed:
            output_backup.rename(output)
        if receipt_existed:
            receipt_backup.rename(receipt)
        raise
    if output_backup.is_dir():
        shutil.rmtree(output_backup)
    else:
        output_backup.unlink(missing_ok=True)
    receipt_backup.unlink(missing_ok=True)


def _write_summary(config: Config, result: SyncResult) -> None:
    summary_path = config.project.state_dir / "sync-summary.json"
    atomic_write(summary_path, json.dumps(result.to_dict(), indent=2, sort_keys=True) + "\n")


def sync_targets(config: Config, names: list[str] | None = None) -> SyncResult:
    selected = select_targets(config, names)
    config.project.state_dir.mkdir(parents=True, exist_ok=True)
    (config.project.state_dir / "receipts").mkdir(parents=True, exist_ok=True)
    (config.project.state_dir / "refusals").mkdir(parents=True, exist_ok=True)
    staging_parent = config.project.state_dir / "staging"
    staging_parent.mkdir(parents=True, exist_ok=True)
    results: list[TargetSyncResult] = []
    for target in selected:
        compile_result: CompileResult | None = None
        verification_result: VerificationResult | None = None
        receipt_path = config.project.state_dir / "receipts" / f"{target.name}.receipt.json"
        refusal_path = config.project.state_dir / "refusals" / f"{target.name}.refusal.json"
        staging_root = staging_parent / f"{target.name}-{target_fingerprint(target)[:16]}"
        if staging_root.exists():
            shutil.rmtree(staging_root)
        staged_output = staging_root / "generated"
        staged_receipt = staging_root / "receipt.json"
        try:
            if target.sandbox != "required":
                raise OxideLiftError(
                    "Phase 1 sync requires sandbox = \"required\"",
                    "SANDBOX_UNAVAILABLE",
                    {"sandbox": target.sandbox},
                    4,
                )
            compile_result = compile_target(
                target.source,
                target.symbol,
                target.runtime,
                staged_output,
                check=True,
            )
            runner = build_runner(staged_output, release=True)
            verification_result = verify(
                runtime=target.runtime,
                source=target.source,
                symbol=target.symbol,
                candidate=runner,
                inputs=target.inputs,
                sandbox_mode=target.sandbox,
            )
            if (
                verification_result.sandbox.get("network_isolated") is not True
                or verification_result.sandbox.get("effective") != "isolated"
            ):
                raise OxideLiftError(
                    "Phase 1 sync requires effective network isolation",
                    "SANDBOX_UNAVAILABLE",
                    verification_result.to_dict(),
                    4,
                )
            if verification_result.parity_pct < target.minimum_parity_pct:
                raise OxideLiftError(
                    "differential parity is below the Phase 1 threshold",
                    "PARITY_BELOW_THRESHOLD",
                    verification_result.to_dict(),
                    5,
                )
            if verification_result.cpu_reduction_pct < target.minimum_cpu_reduction_pct:
                raise OxideLiftError(
                    "CPU reduction is below the Phase 1 threshold",
                    "CPU_REDUCTION_BELOW_THRESHOLD",
                    verification_result.to_dict(),
                    5,
                )
            write_verification(
                staged_receipt,
                config.project.signing_key,
                target=target.name,
                source_sha256=compile_result.source_sha256,
                generated_files=compile_result.files,
                verification=verification_result.to_dict(),
                thresholds={
                    "minimum_parity_pct": target.minimum_parity_pct,
                    "minimum_cpu_reduction_pct": target.minimum_cpu_reduction_pct,
                },
            )
            promoted_compile = compile_result.to_dict()
            promoted_compile["output"] = str(target.output)
            _promote_transaction(staged_output, target.output, staged_receipt, receipt_path)
            refusal_path.unlink(missing_ok=True)
            results.append(
                TargetSyncResult(
                    target.name,
                    "verified",
                    promoted_compile,
                    verification_result.to_dict(),
                    str(receipt_path),
                    None,
                    "verified and promoted",
                )
            )
        except OxideLiftError as exc:
            write_refusal(
                refusal_path,
                config.project.signing_key,
                reason_code=exc.code,
                message=exc.message,
                target=target.name,
                evidence={
                    "details": exc.details,
                    "compile": compile_result.to_dict() if compile_result else None,
                    "verification": verification_result.to_dict() if verification_result else None,
                },
                requirements={
                    "phase": 1,
                    "minimum_parity_pct": target.minimum_parity_pct,
                    "minimum_cpu_reduction_pct": target.minimum_cpu_reduction_pct,
                    "sandbox": target.sandbox,
                },
            )
            results.append(
                TargetSyncResult(
                    target.name,
                    "refused",
                    compile_result.to_dict() if compile_result else None,
                    verification_result.to_dict() if verification_result else None,
                    None,
                    str(refusal_path),
                    exc.message,
                )
            )
        except (OSError, subprocess.SubprocessError, ValueError, shutil.Error) as exc:
            write_refusal(
                refusal_path,
                config.project.signing_key,
                reason_code="PIPELINE_ERROR",
                message=str(exc),
                target=target.name,
                evidence={"compile": compile_result.to_dict() if compile_result else None},
                requirements={"phase": 1, "sandbox": target.sandbox},
            )
            results.append(
                TargetSyncResult(
                    target.name,
                    "refused",
                    compile_result.to_dict() if compile_result else None,
                    None,
                    None,
                    str(refusal_path),
                    str(exc),
                )
            )
        finally:
            shutil.rmtree(staging_root, ignore_errors=True)
    result = SyncResult(utc_now(), tuple(target.name for target in selected), tuple(results))
    _write_summary(config, result)
    return result
