from __future__ import annotations

import subprocess
from typing import Any

from scripts.run_benchmarks import regression_violations, verification_metrics


def _result(**overrides: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "target": "python_hotpath.score_batch",
        "supported": True,
        "compiled": True,
        "verify_exit_code": 0,
        "parity_pct": 100.0,
        "median_cpu_reduction_pct": 55.0,
    }
    result.update(overrides)
    return result


def test_verification_metrics_parse_success_document() -> None:
    completed = subprocess.CompletedProcess(
        ["oxidelift", "verify"],
        0,
        stdout='{"parity_pct": 100.0, "cpu_reduction_pct": 52.5}\n',
        stderr="",
    )
    assert verification_metrics(completed) == {
        "parity_pct": 100.0,
        "median_cpu_reduction_pct": 52.5,
    }


def test_verification_metrics_parse_failed_gate_details() -> None:
    completed = subprocess.CompletedProcess(
        ["oxidelift", "verify"],
        5,
        stdout="",
        stderr=(
            '{"code":"CPU_REDUCTION_BELOW_THRESHOLD",'
            '"details":{"parity_pct":100.0,"cpu_reduction_pct":37.5}}\n'
        ),
    )
    assert verification_metrics(completed) == {
        "parity_pct": 100.0,
        "median_cpu_reduction_pct": 37.5,
    }


def test_regression_guard_detects_false_positive_parity_on_baseline_target() -> None:
    failures = regression_violations(
        [_result(parity_pct=99.0)], {"python_hotpath.score_batch"}
    )
    assert failures == [
        {"target": "python_hotpath.score_batch", "code": "FALSE_POSITIVE_PARITY"}
    ]


def test_regression_guard_detects_supported_cpu_gate_regression() -> None:
    failures = regression_violations(
        [_result(verify_exit_code=5, median_cpu_reduction_pct=39.9)], set()
    )
    assert failures == [
        {"target": "python_hotpath.score_batch", "code": "CPU_REDUCTION_BELOW_40"}
    ]


def test_regression_guard_ignores_signed_refusal_and_expected_failures() -> None:
    refusal = _result(
        target="python_dynamic_refusal",
        supported=False,
        compiled=False,
        verify_exit_code=None,
        parity_pct=None,
        median_cpu_reduction_pct=None,
    )
    assert regression_violations([refusal], {"python_hotpath.score_batch"}) == []


def test_false_positive_guard_requires_successful_verification() -> None:
    result = _result(verify_exit_code=5, parity_pct=99.0)
    assert regression_violations([result], {"python_hotpath.score_batch"}) == []
