"""Execute the reviewed benchmark corpus and emit canonical benchmark evidence."""

from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType
from typing import Any

from oxidelift import __version__
from oxidelift.compiler import build_runner, compile_target
from oxidelift.errors import OxideLiftError
from oxidelift.refusal import verify_refusal, write_refusal
from oxidelift.signing import create_private_key
from oxidelift.util import utc_now
from oxidelift.verifier import verify

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGETS_SCHEMA = "https://oxidelift.dev/schemas/benchmark-targets/v1"
SUPPORTED_RUNTIMES = frozenset({"python", "typescript"})

# The canonical report carries only these per-result fields. Input rows, source
# contents, environment, credentials and receipt payloads must never appear.
ALLOWED_RESULT_FIELDS = frozenset(
    {
        "target",
        "runtime",
        "outcome",
        "warmups",
        "runs",
        "parity_pct",
        "median_cpu_reduction_pct",
        "minimum_cpu_reduction_pct",
        "reference_median_ns",
        "candidate_median_ns",
        "refusal_code",
        "refusal_signature_verified",
    }
)


def _load_policy() -> ModuleType:
    """Load the reviewed policy module without requiring a package on scripts/."""
    path = Path(__file__).resolve().parent / "benchmark_policy.py"
    spec = importlib.util.spec_from_file_location("benchmark_policy", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load the reviewed benchmark policy module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


policy = _load_policy()


def _bounded_integer(value: object, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise policy.BenchmarkPolicyError(f"manifest {name} must be an integer")
    if not low <= value <= high:
        raise policy.BenchmarkPolicyError(f"manifest {name} must be within {low}..{high}")
    return value


def load_manifest(path: Path) -> dict[str, Any]:
    """Load and validate the reviewed benchmark manifest."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise policy.BenchmarkPolicyError(f"cannot read benchmark manifest: {exc}") from exc
    if not isinstance(value, dict) or value.get("$schema") != TARGETS_SCHEMA:
        raise policy.BenchmarkPolicyError("unsupported benchmark targets schema")
    _bounded_integer(value.get("warmups"), "warmups", 0, 10)
    _bounded_integer(value.get("runs"), "runs", 1, 25)
    targets = value.get("targets")
    if not isinstance(targets, list) or not targets:
        raise policy.BenchmarkPolicyError("manifest targets must be a non-empty array")
    seen: set[str] = set()
    for index, target in enumerate(targets):
        if not isinstance(target, dict):
            raise policy.BenchmarkPolicyError(f"manifest targets[{index}] must be an object")
        name = target.get("name")
        if not isinstance(name, str) or not name:
            raise policy.BenchmarkPolicyError("every manifest target requires a name")
        if name in seen:
            raise policy.BenchmarkPolicyError(f"duplicate manifest target: {name}")
        seen.add(name)
        if target.get("runtime") not in SUPPORTED_RUNTIMES:
            raise policy.BenchmarkPolicyError(f"unsupported runtime for {name}")
        if target.get("expected_outcome") not in {"verified", "signed-refusal"}:
            raise policy.BenchmarkPolicyError(f"unsupported expected outcome for {name}")
        for field in ("source", "symbol"):
            if not isinstance(target.get(field), str) or not target[field]:
                raise policy.BenchmarkPolicyError(f"{name} requires a non-empty {field}")
        if target["expected_outcome"] == "verified" and not target.get("inputs"):
            raise policy.BenchmarkPolicyError(f"{name} requires inputs to be verified")
    return value


def _command_version(name: str) -> str:
    executable = shutil.which(name)
    if executable is None:
        return "absent"
    try:
        completed = subprocess.run(
            [executable, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    output = ((completed.stdout or "") + "\n" + (completed.stderr or "")).strip().splitlines()
    return output[0] if output else "unknown"


def toolchain() -> dict[str, str]:
    """Record the toolchain that produced a measurement, with no environment leakage."""
    return {
        "oxidelift": __version__,
        "python": platform.python_version(),
        "cargo": _command_version("cargo"),
        "rustc": _command_version("rustc"),
        "node": _command_version("node"),
    }


def summarize(parities: list[float], reductions: list[float]) -> dict[str, float]:
    """Summarise measured runs; parity is the worst run, never an average."""
    if not parities or len(parities) != len(reductions):
        raise policy.BenchmarkPolicyError("a measured target requires at least one paired run")
    return {
        "parity_pct": round(min(parities), 6),
        "median_cpu_reduction_pct": round(statistics.median(reductions), 6),
        "minimum_cpu_reduction_pct": round(min(reductions), 6),
    }


def _workspace_name(name: str) -> str:
    return "".join(character if character.isalnum() else "_" for character in name)


def measure_verified(
    target: dict[str, Any], workspace: Path, warmups: int, runs: int
) -> dict[str, Any]:
    """Compile, build and repeatedly verify one supported target."""
    source = REPO_ROOT / str(target["source"])
    inputs = REPO_ROOT / str(target["inputs"])
    output = workspace / _workspace_name(str(target["name"]))
    compile_target(source, str(target["symbol"]), str(target["runtime"]), output, check=False)
    candidate = build_runner(output, release=True)
    parities: list[float] = []
    reductions: list[float] = []
    reference_medians: list[int] = []
    candidate_medians: list[int] = []
    for index in range(warmups + runs):
        result = verify(
            runtime=str(target["runtime"]),
            source=source,
            symbol=str(target["symbol"]),
            candidate=candidate,
            inputs=inputs,
            sandbox_mode="required",
            timeout_seconds=300.0,
        )
        if index < warmups:
            continue
        parities.append(result.parity_pct)
        reductions.append(result.cpu_reduction_pct)
        reference_medians.append(result.reference_median_ns)
        candidate_medians.append(result.candidate_median_ns)
    summary = summarize(parities, reductions)
    return {
        "target": str(target["name"]),
        "runtime": str(target["runtime"]),
        "outcome": "verified",
        "warmups": warmups,
        "runs": runs,
        "reference_median_ns": int(statistics.median(reference_medians)),
        "candidate_median_ns": int(statistics.median(candidate_medians)),
        **summary,
    }


def measure_refusal(target: dict[str, Any], workspace: Path, key_path: Path) -> dict[str, Any]:
    """Prove an expected refusal by signing and verifying a real refusal document."""
    source = REPO_ROOT / str(target["source"])
    output = workspace / _workspace_name(str(target["name"]))
    name = str(target["name"])
    try:
        compile_target(source, str(target["symbol"]), str(target["runtime"]), output, check=False)
    except OxideLiftError as exc:
        document = write_refusal(
            workspace / f"{_workspace_name(name)}.refusal.json",
            key_path,
            reason_code=exc.code,
            message=exc.message,
            target=str(target["symbol"]),
            requirements={"phase": 2, "benchmark": name},
        )
        verified, _ = verify_refusal(document)
        return {
            "target": name,
            "runtime": str(target["runtime"]),
            "outcome": "signed-refusal",
            "refusal_code": exc.code,
            "refusal_signature_verified": verified,
        }
    return {
        "target": name,
        "runtime": str(target["runtime"]),
        "outcome": "unexpectedly-compiled",
    }


def build_report(results: list[dict[str, Any]], toolchain_info: dict[str, str]) -> dict[str, Any]:
    """Assemble canonical report evidence and enforce the per-result field boundary."""
    for result in results:
        extra = sorted(set(result) - ALLOWED_RESULT_FIELDS)
        if extra:
            raise policy.BenchmarkPolicyError(f"report result carries disallowed fields: {extra}")
    return {
        "$schema": policy.REPORT_SCHEMA,
        "generated_at": utc_now(),
        "toolchain": toolchain_info,
        "results": sorted(results, key=lambda item: str(item["target"])),
    }


def run_corpus(manifest_path: Path, workspace: Path) -> dict[str, Any]:
    """Run every manifest target and return canonical report evidence."""
    manifest = load_manifest(manifest_path)
    warmups = int(manifest["warmups"])
    runs = int(manifest["runs"])
    key_path = workspace / "benchmark-signing-key.pem"
    create_private_key(key_path)
    results: list[dict[str, Any]] = []
    for target in manifest["targets"]:
        if target["expected_outcome"] == "signed-refusal":
            results.append(measure_refusal(target, workspace, key_path))
        else:
            results.append(measure_verified(target, workspace, warmups, runs))
    return build_report(results, toolchain())


def _failure_detail(exc: Exception) -> str:
    """Render a bounded, annotation-safe cause for a refused benchmark run.

    The benchmark corpus is public example code, so a short worker stderr tail
    is safe to surface and is the only reliable way to diagnose a CI failure
    without signing in to the run logs.
    """
    summary = str(exc)
    details = getattr(exc, "details", None)
    if not isinstance(details, dict):
        return summary
    parts: list[str] = []
    for key in ("command", "returncode", "expected", "actual", "result_index"):
        if key in details:
            parts.append(f"{key}={details[key]}")
    stderr = details.get("stderr")
    if isinstance(stderr, str) and stderr.strip():
        tail = " / ".join(stderr.strip().splitlines()[-6:])
        parts.append(f"stderr_tail={tail[:600]}")
    if parts:
        return f"{summary} ({'; '.join(parts)})"
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=REPO_ROOT / "benchmarks/targets.json")
    parser.add_argument("--baseline", type=Path, default=REPO_ROOT / "benchmarks/baseline.json")
    parser.add_argument("--digest", type=Path, default=REPO_ROOT / "benchmarks/baseline.sha256")
    parser.add_argument("--report-out", type=Path, default=REPO_ROOT / "benchmark-report.json")
    parser.add_argument(
        "--report-in",
        type=Path,
        help="evaluate an existing report instead of measuring the corpus",
    )
    args = parser.parse_args(argv)

    try:
        baseline = policy.load_baseline(args.baseline, args.digest)
        if args.report_in is not None:
            report = json.loads(args.report_in.read_text(encoding="utf-8"))
        else:
            with tempfile.TemporaryDirectory(prefix="oxidelift-benchmarks-") as directory:
                report = run_corpus(args.manifest, Path(directory))
            args.report_out.write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        violations = policy.evaluate_report(report, baseline)
    except (policy.BenchmarkPolicyError, OxideLiftError) as exc:
        print(f"::error::benchmark run refused: {_failure_detail(exc)}", file=sys.stderr)
        return 1

    for violation in violations:
        print(
            f"::error::benchmark policy violation {violation['code']} "
            f"for target {violation['target']}",
            file=sys.stderr,
        )
    if violations:
        return 1
    print(f"benchmark policy passed for {len(report['results'])} targets")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
