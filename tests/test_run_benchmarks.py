from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "run_benchmarks.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("run_benchmarks", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _load()


def _manifest() -> dict[str, Any]:
    return {
        "$schema": runner.TARGETS_SCHEMA,
        "warmups": 2,
        "runs": 5,
        "targets": [
            {
                "name": "supported",
                "runtime": "python",
                "source": "benchmarks/python/sum_even.py",
                "symbol": "sum_even",
                "inputs": "benchmarks/python/sum_even.jsonl",
                "expected_outcome": "verified",
            }
        ],
    }


def _write(tmp_path: Path, manifest: dict[str, Any]) -> Path:
    path = tmp_path / "targets.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def test_manifest_round_trips_a_valid_document(tmp_path: Path) -> None:
    manifest = _manifest()
    assert runner.load_manifest(_write(tmp_path, manifest)) == manifest


@pytest.mark.parametrize(
    ("key", "value", "message"),
    [
        ("$schema", "https://example.invalid/other", "unsupported benchmark targets schema"),
        ("warmups", True, "warmups must be an integer"),
        ("warmups", 11, "warmups must be within"),
        ("runs", 0, "runs must be within"),
        ("runs", 2.5, "runs must be an integer"),
        ("targets", [], "targets must be a non-empty array"),
    ],
)
def test_manifest_rejects_malformed_documents(
    tmp_path: Path, key: str, value: object, message: str
) -> None:
    manifest = _manifest()
    manifest[key] = value
    with pytest.raises(runner.policy.BenchmarkPolicyError, match=message):
        runner.load_manifest(_write(tmp_path, manifest))


def test_manifest_rejects_duplicate_targets(tmp_path: Path) -> None:
    manifest = _manifest()
    targets = manifest["targets"]
    assert isinstance(targets, list)
    targets.append(dict(targets[0]))
    with pytest.raises(runner.policy.BenchmarkPolicyError, match="duplicate manifest target"):
        runner.load_manifest(_write(tmp_path, manifest))


def test_manifest_requires_inputs_for_a_verified_target(tmp_path: Path) -> None:
    manifest = _manifest()
    targets = manifest["targets"]
    assert isinstance(targets, list)
    target = targets[0]
    assert isinstance(target, dict)
    del target["inputs"]
    with pytest.raises(runner.policy.BenchmarkPolicyError, match="requires inputs"):
        runner.load_manifest(_write(tmp_path, manifest))


def test_manifest_rejects_an_unsupported_runtime(tmp_path: Path) -> None:
    manifest = _manifest()
    targets = manifest["targets"]
    assert isinstance(targets, list)
    target = targets[0]
    assert isinstance(target, dict)
    target["runtime"] = "ruby"
    with pytest.raises(runner.policy.BenchmarkPolicyError, match="unsupported runtime"):
        runner.load_manifest(_write(tmp_path, manifest))


def test_summary_reports_the_worst_parity_and_the_median_reduction() -> None:
    summary = runner.summarize([100.0, 100.0, 99.5], [61.0, 44.0, 52.0])

    assert summary["parity_pct"] == 99.5
    assert summary["median_cpu_reduction_pct"] == 52.0
    assert summary["minimum_cpu_reduction_pct"] == 44.0


def test_summary_requires_paired_measured_runs() -> None:
    with pytest.raises(runner.policy.BenchmarkPolicyError, match="at least one paired run"):
        runner.summarize([], [])
    with pytest.raises(runner.policy.BenchmarkPolicyError, match="at least one paired run"):
        runner.summarize([100.0], [50.0, 50.0])


def test_report_sorts_results_and_uses_the_reviewed_schema() -> None:
    report = runner.build_report(
        [
            {"target": "zeta", "runtime": "python", "outcome": "verified"},
            {"target": "alpha", "runtime": "python", "outcome": "verified"},
        ],
        {"oxidelift": "0.2.0"},
    )

    assert report["$schema"] == runner.policy.REPORT_SCHEMA
    assert [result["target"] for result in report["results"]] == ["alpha", "zeta"]


def test_report_refuses_fields_outside_the_evidence_boundary() -> None:
    with pytest.raises(runner.policy.BenchmarkPolicyError, match="disallowed fields"):
        runner.build_report(
            [
                {
                    "target": "alpha",
                    "runtime": "python",
                    "outcome": "verified",
                    "input_rows": [{"email": "person@example.invalid"}],
                }
            ],
            {"oxidelift": "0.2.0"},
        )


def test_an_unexpectedly_compiled_refusal_target_fails_the_policy() -> None:
    baseline = {
        "$schema": runner.policy.BASELINE_SCHEMA,
        "targets": {"unsupported": {"outcome": "signed-refusal"}},
    }
    report = runner.build_report(
        [{"target": "unsupported", "runtime": "python", "outcome": "unexpectedly-compiled"}],
        {"oxidelift": "0.2.0"},
    )

    assert runner.policy.evaluate_report(report, baseline) == [
        {"target": "unsupported", "code": "EXPECTED_REFUSAL_NOT_PROVEN"}
    ]


def test_run_corpus_creates_and_uses_an_ephemeral_refusal_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest = _manifest()
    targets = manifest["targets"]
    assert isinstance(targets, list)
    target = targets[0]
    assert isinstance(target, dict)
    target["name"] = "unsupported"
    target["expected_outcome"] = "signed-refusal"
    del target["inputs"]

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise runner.OxideLiftError("unsupported fixture", code="UNSUPPORTED_SOURCE")

    monkeypatch.setattr(runner, "compile_target", refuse)
    monkeypatch.setattr(runner, "toolchain", lambda: {"oxidelift": "test"})

    report = runner.run_corpus(_write(tmp_path, manifest), tmp_path)
    result = report["results"][0]

    assert (tmp_path / "benchmark-signing-key.pem").is_file()
    assert result["outcome"] == "signed-refusal"
    assert result["refusal_code"] == "UNSUPPORTED_SOURCE"
    assert result["refusal_signature_verified"] is True
    assert "PRIVATE KEY" not in json.dumps(report)


def test_toolchain_record_never_leaks_the_environment() -> None:
    record = runner.toolchain()

    assert set(record) == {"oxidelift", "python", "cargo", "rustc", "node"}
    assert all(isinstance(value, str) for value in record.values())


def test_repository_manifest_agrees_with_the_reviewed_baseline() -> None:
    manifest = runner.load_manifest(ROOT / "benchmarks" / "targets.json")
    baseline = runner.policy.load_baseline(
        ROOT / "benchmarks" / "baseline.json",
        ROOT / "benchmarks" / "baseline.sha256",
    )
    targets = baseline["targets"]
    assert isinstance(targets, dict)

    names = {str(target["name"]) for target in manifest["targets"]}
    assert names == set(targets)
    for target in manifest["targets"]:
        expected = targets[str(target["name"])]
        assert isinstance(expected, dict)
        assert target["expected_outcome"] == expected["outcome"]


def test_repository_corpus_files_exist() -> None:
    manifest = runner.load_manifest(ROOT / "benchmarks" / "targets.json")
    for target in manifest["targets"]:
        assert (ROOT / str(target["source"])).is_file()
        if target["expected_outcome"] == "verified":
            assert (ROOT / str(target["inputs"])).is_file()
