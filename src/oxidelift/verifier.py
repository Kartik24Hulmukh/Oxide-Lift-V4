from __future__ import annotations

import json
import math
import shutil
import statistics
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from oxidelift.errors import VerificationError
from oxidelift.sandbox import (
    SandboxDecision,
    SandboxMode,
    decide,
    minimal_environment,
    sandboxed_command,
)
from oxidelift.util import canonical_json, load_jsonl, sha256_file


@dataclass(frozen=True, slots=True)
class Counterexample:
    index: int
    input_sha256: str
    expected: Any
    actual: Any


@dataclass(frozen=True, slots=True)
class VerificationResult:
    cases: int
    passed: int
    parity_pct: float
    reference_median_ns: int
    candidate_median_ns: int
    cpu_reduction_pct: float
    input_sha256: str
    sandbox: dict[str, Any]
    counterexample: Counterexample | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _run_worker(
    command: list[str],
    cases: list[Any],
    cwd: Path,
    sandbox: SandboxDecision,
    timeout_seconds: float,
) -> list[dict[str, Any]]:
    payload = "".join(canonical_json(case) + "\n" for case in cases)
    with sandboxed_command(command, cwd, sandbox) as (wrapped, actual_cwd):
        try:
            completed = subprocess.run(
                wrapped,
                cwd=actual_cwd,
                input=payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
                check=False,
                env=minimal_environment(),
            )
        except subprocess.TimeoutExpired as exc:
            raise VerificationError("verification worker timed out", command=command[0]) from exc
    if completed.returncode != 0:
        raise VerificationError(
            "verification worker failed",
            command=command[0],
            returncode=completed.returncode,
            stderr=completed.stderr[-8000:],
        )
    if len(completed.stdout.encode("utf-8")) > 64 * 1024 * 1024:
        raise VerificationError("verification output exceeded 64 MiB")
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    if len(lines) != len(cases):
        raise VerificationError(
            "verification worker returned the wrong result count",
            expected=len(cases),
            actual=len(lines),
            stderr=completed.stderr[-2000:],
        )
    results: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise VerificationError("worker returned invalid JSON", result_index=index) from exc
        if not isinstance(value, dict) or not isinstance(value.get("ok"), bool):
            raise VerificationError("worker result violates the protocol", result_index=index)
        elapsed = value.get("elapsed_ns")
        if isinstance(elapsed, bool) or not isinstance(elapsed, int | float) or elapsed < 0:
            raise VerificationError("worker result has invalid elapsed_ns", result_index=index)
        results.append(value)
    return results


def _numeric_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, int | float) and isinstance(right, int | float):
        return (
            math.isfinite(float(left))
            and math.isfinite(float(right))
            and float(left) == float(right)
        )
    return False


def _values_equal(left: Any, right: Any) -> bool:
    if _numeric_equal(left, right):
        return True
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _values_equal(left[key], right[key]) for key in left
        )
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _values_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    return bool(left == right)


def _result_equal(reference: dict[str, Any], candidate: dict[str, Any]) -> bool:
    if reference["ok"] is not candidate["ok"]:
        return False
    if reference["ok"]:
        return _values_equal(reference.get("value"), candidate.get("value"))
    expected = reference.get("exception")
    actual = candidate.get("exception")
    return isinstance(expected, dict) and isinstance(actual, dict) and expected == actual


def _candidate_command(candidate: Path) -> list[str]:
    """Return a portable command for a native runner or Python test candidate."""
    if candidate.suffix.casefold() == ".py":
        return [sys.executable, "-I", str(candidate)]
    return [str(candidate)]


def verify(
    *,
    runtime: str,
    source: Path,
    symbol: str,
    candidate: Path,
    inputs: Path,
    sandbox_mode: SandboxMode = "required",
    timeout_seconds: float = 120.0,
    maximum_cases: int = 1_000_000,
) -> VerificationResult:
    if maximum_cases < 1 or maximum_cases > 1_000_000:
        raise ValueError("maximum_cases must be between 1 and 1,000,000")
    cases = load_jsonl(inputs)
    if not cases:
        raise VerificationError("verification input set is empty")
    if len(cases) > maximum_cases:
        raise VerificationError(
            "verification input count exceeds configured maximum", cases=len(cases)
        )
    sandbox = decide(sandbox_mode)
    if runtime == "python":
        reference_command = [
            sys.executable,
            "-I",
            str(Path(__file__).with_name("reference_worker.py")),
            str(source.resolve()),
            symbol,
        ]
    elif runtime == "typescript":
        node = shutil.which("node")
        if node is None:
            raise VerificationError("Node.js is required for TypeScript reference execution")
        reference_command = [
            node,
            str(Path(__file__).with_name("node_reference_worker.js")),
            str(source.resolve()),
            symbol,
        ]
    else:
        raise VerificationError(f"unsupported runtime: {runtime}")
    candidate_path = candidate.resolve()
    if not candidate_path.is_file():
        raise VerificationError(f"candidate executable does not exist: {candidate_path}")
    reference_results = _run_worker(
        reference_command, cases, source.resolve().parent, sandbox, timeout_seconds
    )
    candidate_results = _run_worker(
        _candidate_command(candidate_path),
        cases,
        candidate_path.parent,
        sandbox,
        timeout_seconds,
    )
    passed = 0
    counterexample: Counterexample | None = None
    for index, (expected, actual, case) in enumerate(
        zip(reference_results, candidate_results, cases, strict=True)
    ):
        if _result_equal(expected, actual):
            passed += 1
            continue
        counterexample = Counterexample(
            index,
            "sha256:"
            + __import__("hashlib")
            .sha256(canonical_json(case).encode("ascii"))
            .hexdigest(),
            {key: value for key, value in expected.items() if key != "elapsed_ns"},
            {key: value for key, value in actual.items() if key != "elapsed_ns"},
        )
        break
    reference_times = [int(item["elapsed_ns"]) for item in reference_results]
    candidate_times = [int(item["elapsed_ns"]) for item in candidate_results]
    reference_median = int(statistics.median(reference_times))
    candidate_median = int(statistics.median(candidate_times))
    reduction = (
        (1.0 - candidate_median / reference_median) * 100.0 if reference_median > 0 else 0.0
    )
    return VerificationResult(
        len(cases),
        passed,
        round(passed / len(cases) * 100.0, 6),
        reference_median,
        candidate_median,
        round(reduction, 6),
        "sha256:" + sha256_file(inputs),
        asdict(sandbox),
        counterexample,
    )
