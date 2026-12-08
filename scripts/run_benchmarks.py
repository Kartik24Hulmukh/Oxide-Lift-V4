from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MINIMUM_CPU_REDUCTION_PCT = 40.0


def _object(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _json_object(text: str) -> dict[str, Any]:
    try:
        return _object(json.loads(text))
    except json.JSONDecodeError:
        return {}


def _number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def verification_metrics(result: subprocess.CompletedProcess[str]) -> dict[str, float | None]:
    document = _json_object(result.stdout if result.returncode == 0 else result.stderr)
    details = _object(document.get("details"))
    payload = details if "parity_pct" in details else document
    return {
        "parity_pct": _number(payload.get("parity_pct")),
        "median_cpu_reduction_pct": _number(payload.get("cpu_reduction_pct")),
    }


def regression_violations(
    results: list[dict[str, Any]], previously_compiled: set[str]
) -> list[dict[str, str]]:
    violations: list[dict[str, str]] = []
    for result in results:
        target = str(result["target"])
        parity_pct = _number(result.get("parity_pct"))
        cpu_reduction_pct = _number(result.get("median_cpu_reduction_pct"))
        if (
            target in previously_compiled
            and result.get("compiled") is True
            and result.get("verify_exit_code") == 0
            and parity_pct is not None
            and parity_pct < 100.0
        ):
            violations.append(
                {"target": target, "code": "FALSE_POSITIVE_PARITY"}
            )
        if (
            result.get("supported") is True
            and result.get("compiled") is True
            and cpu_reduction_pct is not None
            and cpu_reduction_pct < MINIMUM_CPU_REDUCTION_PCT
        ):
            violations.append(
                {"target": target, "code": "CPU_REDUCTION_BELOW_40"}
            )
    return violations


def _run(command: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = (
            exc.stdout.decode(errors="replace")
            if isinstance(exc.stdout, bytes)
            else exc.stdout
        )
        stderr = (
            exc.stderr.decode(errors="replace")
            if isinstance(exc.stderr, bytes)
            else exc.stderr
        )
        message = f"command timed out after {timeout} seconds"
        return subprocess.CompletedProcess(
            command, 124, stdout or "", f"{stderr or ''}{message}\n"
        )
    except OSError as exc:
        return subprocess.CompletedProcess(command, 127, "", str(exc))


def _cli() -> list[str]:
    executable = shutil.which("oxidelift")
    return [executable] if executable else [sys.executable, "-m", "oxidelift"]


def _within_root(relative_path: str) -> Path:
    path = (ROOT / relative_path).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError(f"benchmark path escapes repository: {relative_path}")
    return path


def _read_manifest(path: Path) -> list[dict[str, Any]]:
    manifest = _object(json.loads(path.read_text(encoding="utf-8")))
    targets = manifest.get("targets")
    if not isinstance(targets, list) or not all(isinstance(item, dict) for item in targets):
        raise ValueError("benchmark targets manifest must contain a targets array")
    return targets


def _refusal_is_signed(refusal_path: Path, cli: list[str]) -> bool:
    if not refusal_path.is_file():
        return False
    result = _run([*cli, "refusal", "verify", str(refusal_path)], timeout=30)
    return result.returncode == 0 and _json_object(result.stdout).get("ok") is True


def _run_target(
    target: dict[str, Any], cli: list[str], state_dir: Path, previously_compiled: set[str]
) -> dict[str, Any]:
    name = str(target["name"])
    source = _within_root(str(target["source"]))
    inputs = _within_root(str(target["inputs"]))
    profile = target.get("profile")
    xray_command = [*cli, "xray", str(source), "--format", "json"]
    if isinstance(profile, str):
        xray_command.extend(["--profile", str(_within_root(profile))])
    xray = _run(xray_command, timeout=60)

    output = state_dir / name.replace(".", "-")
    refusal_path = state_dir / f"{name.replace('.', '-')}.refusal.json"
    compile_result = _run(
        [
            *cli,
            "compile",
            "--runtime",
            str(target["runtime"]),
            "--source",
            str(source),
            "--symbol",
            str(target["symbol"]),
            "--output",
            str(output),
            "--build-runner",
            "--refusal-out",
            str(refusal_path),
            "--signing-key",
            str(state_dir.parent / ".oxidelift" / "signing-key.pem"),
        ],
        timeout=1800,
    )
    compile_document = _json_object(compile_result.stdout)
    error_document = _json_object(compile_result.stderr)
    refusal_code = error_document.get("code")
    if not isinstance(refusal_code, str):
        refusal_code = None
    runner_value = compile_document.get("runner")
    runner = Path(runner_value) if isinstance(runner_value, str) else None
    compiled = compile_result.returncode == 0 and runner is not None and runner.is_file()
    refusal_signed = _refusal_is_signed(refusal_path, cli)

    verify_result: subprocess.CompletedProcess[str] | None = None
    metrics: dict[str, float | None] = {
        "parity_pct": None,
        "median_cpu_reduction_pct": None,
    }
    if compiled and runner is not None:
        verify_result = _run(
            [
                *cli,
                "verify",
                "--runtime",
                str(target["runtime"]),
                "--source",
                str(source),
                "--symbol",
                str(target["symbol"]),
                "--candidate",
                str(runner),
                "--inputs",
                str(inputs),
                "--sandbox",
                "required",
                "--minimum-cpu-reduction-pct=40",
            ],
            timeout=600,
        )
        metrics = verification_metrics(verify_result)
        refusal_document = _json_object(verify_result.stderr)
        if isinstance(refusal_document.get("code"), str):
            refusal_code = str(refusal_document["code"])

    return {
        "target": name,
        "runtime": str(target["runtime"]),
        "supported": target.get("supported") is True,
        "expected_refusal": target.get("expected_refusal") is True,
        "previously_compiled": name in previously_compiled,
        "xray_ok": xray.returncode == 0,
        "compiled": compiled,
        "parity_pct": metrics["parity_pct"],
        "median_cpu_reduction_pct": metrics["median_cpu_reduction_pct"],
        "verify_exit_code": verify_result.returncode if verify_result else None,
        "refusal_code": refusal_code,
        "refusal_signed": refusal_signed,
        "outcome": (
            "expected-refusal"
            if not compiled
            and target.get("expected_refusal") is True
            and refusal_signed
            else "compiled"
            if compiled
            else "compile-failed"
        ),
    }


def _summary(results: list[dict[str, Any]], violations: list[dict[str, str]]) -> None:
    headers = ("Target", "Compiled", "Parity %", "Median CPU reduction %", "Refusal code")
    rows = [
        (
            str(result["target"]),
            "yes" if result["compiled"] else "no",
            "-" if result["parity_pct"] is None else f'{result["parity_pct"]:.2f}',
            "-"
            if result["median_cpu_reduction_pct"] is None
            else f'{result["median_cpu_reduction_pct"]:.2f}',
            str(result["refusal_code"] or "-"),
        )
        for result in results
    ]
    widths = [
        max(len(header), *(len(row[index]) for row in rows))
        for index, header in enumerate(headers)
    ]
    print("  ".join(header.ljust(widths[index]) for index, header in enumerate(headers)))
    print("  ".join("-" * width for width in widths))
    for row in rows:
        print("  ".join(value.ljust(widths[index]) for index, value in enumerate(row)))
    if violations:
        print("Regression guard failed: " + ", ".join(item["code"] for item in violations))
    else:
        print("Regression guard passed.")


def run(report_path: Path, manifest_path: Path, baseline_path: Path) -> int:
    targets = _read_manifest(manifest_path)
    baseline = _object(json.loads(baseline_path.read_text(encoding="utf-8")))
    previously_compiled_value = baseline.get("previously_compiled", [])
    previously_compiled = (
        {item for item in previously_compiled_value if isinstance(item, str)}
        if isinstance(previously_compiled_value, list)
        else set()
    )
    cli = _cli()
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="oxidelift-benchmarks-") as directory:
        state_dir = Path(directory) / "state"
        state_dir.mkdir()
        init = _run(
            [
                *cli,
                "init",
                "--config",
                str(state_dir / "oxidelift.toml"),
                "--force",
            ],
            timeout=30,
        )
        if init.returncode != 0:
            print(init.stderr, file=sys.stderr, end="")
        for target in targets:
            results.append(_run_target(target, cli, state_dir, previously_compiled))
    violations = regression_violations(results, previously_compiled)
    report = {
        "schema": "oxidelift.benchmark-report/v1",
        "minimum_cpu_reduction_pct": MINIMUM_CPU_REDUCTION_PCT,
        "results": results,
        "guard_failures": violations,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _summary(results, violations)
    print(f"Report written to {report_path}")
    return 1 if violations else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run offline OxideLift benchmarks.")
    parser.add_argument("--report", type=Path, default=ROOT / "benchmark-report.json")
    parser.add_argument("--manifest", type=Path, default=ROOT / "benchmarks" / "targets.json")
    parser.add_argument("--baseline", type=Path, default=ROOT / "benchmarks" / "baseline.json")
    args = parser.parse_args(argv)
    return run(args.report, args.manifest, args.baseline)


if __name__ == "__main__":
    raise SystemExit(main())
