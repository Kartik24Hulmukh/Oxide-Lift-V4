from __future__ import annotations

import importlib.util
import json
from copy import deepcopy
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "benchmark_policy.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("benchmark_policy", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


policy = _load()


def _baseline() -> dict[str, object]:
    return {
        "$schema": policy.BASELINE_SCHEMA,
        "targets": {
            "supported": {
                "outcome": "verified",
                "median_cpu_reduction_pct": 52.0,
                "tolerance_pct": 5.0,
            },
            "unsupported": {"outcome": "signed-refusal"},
        },
    }


def _report() -> dict[str, object]:
    return {
        "$schema": policy.REPORT_SCHEMA,
        "results": [
            {
                "target": "supported",
                "outcome": "verified",
                "parity_pct": 100.0,
                "median_cpu_reduction_pct": 50.0,
            },
            {
                "target": "unsupported",
                "outcome": "signed-refusal",
                "refusal_code": "UNSUPPORTED_SOURCE",
                "refusal_signature_verified": True,
            },
        ],
    }


def test_policy_accepts_verified_and_signed_refusal_results() -> None:
    assert policy.evaluate_report(_report(), _baseline()) == []


def test_policy_never_allows_tolerance_to_lower_hard_floor() -> None:
    report = _report()
    supported = report["results"][0]
    assert isinstance(supported, dict)
    supported["median_cpu_reduction_pct"] = 39.999

    codes = {failure["code"] for failure in policy.evaluate_report(report, _baseline())}
    assert codes == {"CPU_REDUCTION_BELOW_40", "HISTORICAL_PERFORMANCE_REGRESSION"}


def test_policy_rejects_false_positive_parity() -> None:
    report = _report()
    supported = report["results"][0]
    assert isinstance(supported, dict)
    supported["parity_pct"] = 99.999

    assert policy.evaluate_report(report, _baseline()) == [
        {"target": "supported", "code": "PARITY_BELOW_100"}
    ]


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), True])
def test_policy_rejects_non_finite_or_boolean_metrics(value: object) -> None:
    report = _report()
    supported = report["results"][0]
    assert isinstance(supported, dict)
    supported["parity_pct"] = value

    with pytest.raises(policy.BenchmarkPolicyError, match="finite number"):
        policy.evaluate_report(report, _baseline())


def test_policy_rejects_missing_or_extra_targets() -> None:
    report = _report()
    results = report["results"]
    assert isinstance(results, list)
    results.pop()

    with pytest.raises(policy.BenchmarkPolicyError, match="target set changed"):
        policy.evaluate_report(report, _baseline())


def test_policy_rejects_unsigned_expected_refusal() -> None:
    report = _report()
    refusal = report["results"][1]
    assert isinstance(refusal, dict)
    refusal["refusal_signature_verified"] = False

    assert policy.evaluate_report(report, _baseline()) == [
        {"target": "unsupported", "code": "EXPECTED_REFUSAL_NOT_PROVEN"}
    ]


def test_policy_rejects_supported_target_that_becomes_refused() -> None:
    report = _report()
    supported = report["results"][0]
    assert isinstance(supported, dict)
    supported["outcome"] = "signed-refusal"

    assert policy.evaluate_report(report, _baseline()) == [
        {"target": "supported", "code": "SUPPORTED_TARGET_NOT_VERIFIED"}
    ]


def test_load_baseline_requires_matching_reviewed_digest(tmp_path: Path) -> None:
    baseline = _baseline()
    baseline_path = tmp_path / "baseline.json"
    digest_path = tmp_path / "baseline.sha256"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    digest_path.write_text(policy.document_sha256(baseline) + "\n", encoding="ascii")

    assert policy.load_baseline(baseline_path, digest_path) == baseline

    tampered = deepcopy(baseline)
    targets = tampered["targets"]
    assert isinstance(targets, dict)
    supported = targets["supported"]
    assert isinstance(supported, dict)
    supported["tolerance_pct"] = 20.0
    baseline_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(policy.BenchmarkPolicyError, match="digest mismatch"):
        policy.load_baseline(baseline_path, digest_path)


def test_repository_baseline_digest_matches_reviewed_file() -> None:
    root = Path(__file__).resolve().parents[1]
    baseline = policy.load_baseline(
        root / "benchmarks" / "baseline.json",
        root / "benchmarks" / "baseline.sha256",
    )
    targets = baseline["targets"]
    assert isinstance(targets, dict)
    assert set(targets) == {
        "python_dynamic_refusal",
        "python_hotpath.score_batch",
        "python_sum_even",
        "typescript_hotpath.scoreNumber",
    }
