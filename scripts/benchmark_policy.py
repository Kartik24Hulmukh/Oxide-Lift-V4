"""Fail-closed policy for OxideLift benchmark reports and baselines."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

REPORT_SCHEMA = "https://oxidelift.dev/schemas/benchmark-report/v1"
BASELINE_SCHEMA = "https://oxidelift.dev/schemas/benchmark-baseline/v1"
MINIMUM_CPU_REDUCTION_PCT = 40.0
MAXIMUM_TOLERANCE_PCT = 20.0


class BenchmarkPolicyError(ValueError):
    """A benchmark document is malformed or violates policy."""


def canonical_bytes(value: object) -> bytes:
    """Return the one canonical representation used for baseline integrity."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def document_sha256(value: object) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _object(value: object, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BenchmarkPolicyError(f"{name} must be an object")
    return value


def _finite_number(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise BenchmarkPolicyError(f"{name} must be a finite number")
    number = float(value)
    if not math.isfinite(number):
        raise BenchmarkPolicyError(f"{name} must be a finite number")
    return number


def load_baseline(path: Path, digest_path: Path) -> dict[str, Any]:
    """Load a baseline only when its separately reviewed digest matches."""
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        expected = digest_path.read_text(encoding="ascii").strip().lower()
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BenchmarkPolicyError(f"cannot read benchmark baseline: {exc}") from exc
    baseline = _object(value, "baseline")
    if baseline.get("$schema") != BASELINE_SCHEMA:
        raise BenchmarkPolicyError("unsupported benchmark baseline schema")
    if len(expected) != 64 or any(character not in "0123456789abcdef" for character in expected):
        raise BenchmarkPolicyError("baseline digest must be a lowercase SHA-256 value")
    if document_sha256(baseline) != expected:
        raise BenchmarkPolicyError("benchmark baseline digest mismatch")
    return baseline


def evaluate_report(
    report: dict[str, Any], baseline: dict[str, Any]
) -> list[dict[str, str]]:
    """Return deterministic violations; an empty list is the only passing result."""
    if report.get("$schema") != REPORT_SCHEMA:
        raise BenchmarkPolicyError("unsupported benchmark report schema")
    baseline_targets = _object(baseline.get("targets"), "baseline.targets")
    results_value = report.get("results")
    if not isinstance(results_value, list):
        raise BenchmarkPolicyError("report.results must be an array")

    results: dict[str, dict[str, Any]] = {}
    for index, value in enumerate(results_value):
        result = _object(value, f"report.results[{index}]")
        target = result.get("target")
        if not isinstance(target, str) or not target:
            raise BenchmarkPolicyError("every result requires a non-empty target")
        if target in results:
            raise BenchmarkPolicyError(f"duplicate benchmark result: {target}")
        results[target] = result

    if set(results) != set(baseline_targets):
        missing = sorted(set(baseline_targets) - set(results))
        extra = sorted(set(results) - set(baseline_targets))
        raise BenchmarkPolicyError(
            f"benchmark target set changed; missing={missing}, extra={extra}"
        )

    violations: list[dict[str, str]] = []
    for target in sorted(results):
        result = results[target]
        expected = _object(baseline_targets[target], f"baseline target {target}")
        expected_outcome = expected.get("outcome")
        outcome = result.get("outcome")
        if expected_outcome == "verified":
            if outcome != "verified":
                violations.append({"target": target, "code": "SUPPORTED_TARGET_NOT_VERIFIED"})
                continue
            parity = _finite_number(result.get("parity_pct"), f"{target}.parity_pct")
            reduction = _finite_number(
                result.get("median_cpu_reduction_pct"),
                f"{target}.median_cpu_reduction_pct",
            )
            if parity != 100.0:
                violations.append({"target": target, "code": "PARITY_BELOW_100"})
            if reduction < MINIMUM_CPU_REDUCTION_PCT:
                violations.append({"target": target, "code": "CPU_REDUCTION_BELOW_40"})
            historical = expected.get("median_cpu_reduction_pct")
            tolerance = _finite_number(
                expected.get("tolerance_pct", 0.0), f"{target}.tolerance_pct"
            )
            if not 0.0 <= tolerance <= MAXIMUM_TOLERANCE_PCT:
                raise BenchmarkPolicyError(f"{target}.tolerance_pct is outside 0..20")
            if historical is not None:
                historical_value = _finite_number(
                    historical, f"baseline {target}.median_cpu_reduction_pct"
                )
                historical_floor = max(
                    MINIMUM_CPU_REDUCTION_PCT, historical_value - tolerance
                )
                if reduction < historical_floor:
                    violations.append(
                        {"target": target, "code": "HISTORICAL_PERFORMANCE_REGRESSION"}
                    )
        elif expected_outcome == "signed-refusal":
            valid_refusal = (
                outcome == "signed-refusal"
                and result.get("refusal_signature_verified") is True
                and isinstance(result.get("refusal_code"), str)
                and bool(result["refusal_code"])
            )
            if not valid_refusal:
                violations.append({"target": target, "code": "EXPECTED_REFUSAL_NOT_PROVEN"})
        else:
            raise BenchmarkPolicyError(f"unsupported baseline outcome for {target}")
    return violations
