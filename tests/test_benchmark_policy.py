from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

import pytest

from scripts.benchmark_policy import (
    BASELINE_SCHEMA,
    REPORT_SCHEMA,
    BenchmarkPolicyError,
    document_sha256,
    evaluate_report,
    load_baseline,
)


def _baseline() -> dict[str, object]:
    return {
        "$schema": BASELINE_SCHEMA,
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
        "$schema": REPORT_SCHEMA,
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
    assert evaluate_report(_report(), _baseline()) == []


def test_policy_never_allows_tolerance_to_lower_hard_floor() -> None:
    report = _report()
    supported = report["results"][0]
    assert isinstance(supported, dict)
    supported["median_cpu_reduction_pct"] = 39.999

    assert {failure["code"] for failure in evaluate_report(report, _baseline())} == {
        "CPU_REDUCTION_BELOW_40",
        "HISTORICAL_PERFORMANCE_REGRESSION",
    }


def test_policy_rejects_false_positive_parity() -> None:
    report = _report()
    supported = report["results"][0]
    assert isinstance(supported, dict)
    supported["parity_pct"] = 99.999

    assert evaluate_report(report, _baseline()) == [
        {"target": "supported", "code": "PARITY_BELOW_100"}
    ]


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), True])
def test_policy_rejects_non_finite_or_boolean_metrics(value: object) -> None:
    report = _report()
    supported = report["results"][0]
    assert isinstance(supported, dict)
    supported["parity_pct"] = value

    with pytest.raises(BenchmarkPolicyError, match="finite number"):
        evaluate_report(report, _baseline())


def test_policy_rejects_missing_or_extra_targets() -> None:
    report = _report()
    results = report["results"]
    assert isinstance(results, list)
    results.pop()

    with pytest.raises(BenchmarkPolicyError, match="target set changed"):
        evaluate_report(report, _baseline())


def test_policy_rejects_unsigned_expected_refusal() -> None:
    report = _report()
    refusal = report["results"][1]
    assert isinstance(refusal, dict)
    refusal["refusal_signature_verified"] = False

    assert evaluate_report(report, _baseline()) == [
        {"target": "unsupported", "code": "EXPECTED_REFUSAL_NOT_PROVEN"}
    ]


def test_policy_rejects_supported_target_that_becomes_refused() -> None:
    report = _report()
    supported = report["results"][0]
    assert isinstance(supported, dict)
    supported["outcome"] = "signed-refusal"

    assert evaluate_report(report, _baseline()) == [
        {"target": "supported", "code": "SUPPORTED_TARGET_NOT_VERIFIED"}
    ]


def test_load_baseline_requires_matching_reviewed_digest(tmp_path: Path) -> None:
    baseline = _baseline()
    baseline_path = tmp_path / "baseline.json"
    digest_path = tmp_path / "baseline.sha256"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    digest_path.write_text(document_sha256(baseline) + "\n", encoding="ascii")

    assert load_baseline(baseline_path, digest_path) == baseline

    tampered = deepcopy(baseline)
    targets = tampered["targets"]
    assert isinstance(targets, dict)
    supported = targets["supported"]
    assert isinstance(supported, dict)
    supported["tolerance_pct"] = 20.0
    baseline_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(BenchmarkPolicyError, match="digest mismatch"):
        load_baseline(baseline_path, digest_path)
