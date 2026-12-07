from __future__ import annotations

import json
from pathlib import Path

import pytest

from oxidelift.errors import SandboxUnavailableError, VerificationError
from oxidelift.shadow.fingerprint import structure_is_value_free
from oxidelift.shadow.replay import ReplayCase, replay

REFERENCE = Path("examples/shadow/reference_handler.py")
CANDIDATE = Path("examples/shadow/candidate_handler.py")
DIVERGENT = Path("examples/shadow/divergent_handler.py")


def _cases() -> list[ReplayCase]:
    rows = Path("examples/shadow/cases.jsonl").read_text(encoding="utf-8").splitlines()
    return [ReplayCase(request=json.loads(row)["request"]) for row in rows if row.strip()]


def test_replay_reaches_full_parity_for_equivalent_handler() -> None:
    result = replay(
        reference_source=REFERENCE,
        reference_symbol="handle",
        candidate_source=CANDIDATE,
        candidate_symbol="handle",
        cases=_cases(),
        sandbox_mode="disabled",
    )
    assert result.parity_pct == 100.0
    assert result.cases == 4
    assert result.passed == 4
    assert result.discrepancies == ()
    assert result.clusters == ()
    assert result.input_sha256.startswith("sha256:")


def test_replay_clusters_discrepancies_without_raw_values() -> None:
    result = replay(
        reference_source=REFERENCE,
        reference_symbol="handle",
        candidate_source=DIVERGENT,
        candidate_symbol="handle",
        cases=_cases(),
        sandbox_mode="disabled",
    )
    assert result.parity_pct < 100.0
    assert result.clusters
    assert all(cluster.cluster_id.startswith("cluster:") for cluster in result.clusters)
    for discrepancy in result.discrepancies:
        assert discrepancy.request_fingerprint.startswith("sha256:")
        assert structure_is_value_free(discrepancy.reference_shape)
        assert structure_is_value_free(discrepancy.candidate_shape)


def test_discrepancy_evidence_excludes_payload_numbers() -> None:
    cases = [ReplayCase(request={"values": [424242], "bias": 31337})]
    result = replay(
        reference_source=REFERENCE,
        reference_symbol="handle",
        candidate_source=DIVERGENT,
        candidate_symbol="handle",
        cases=cases,
        sandbox_mode="disabled",
    )
    serialized = json.dumps(result.to_dict())
    assert "424242" not in serialized
    assert "31337" not in serialized


def test_identical_mismatches_collapse_into_one_cluster() -> None:
    cases = [
        ReplayCase(request={"values": [1], "bias": 0}),
        ReplayCase(request={"values": [2], "bias": 0}),
        ReplayCase(request={"values": [3], "bias": 0}),
    ]
    result = replay(
        reference_source=REFERENCE,
        reference_symbol="handle",
        candidate_source=DIVERGENT,
        candidate_symbol="handle",
        cases=cases,
        sandbox_mode="disabled",
    )
    assert len(result.clusters) == 1
    assert result.clusters[0].count == 3
    assert result.clusters[0].first_case_index == 0


def test_replay_rejects_empty_case_set() -> None:
    with pytest.raises(VerificationError, match="empty"):
        replay(
            reference_source=REFERENCE,
            reference_symbol="handle",
            candidate_source=CANDIDATE,
            candidate_symbol="handle",
            cases=[],
            sandbox_mode="disabled",
        )


def test_replay_reports_missing_symbol_as_verification_error() -> None:
    with pytest.raises(VerificationError):
        replay(
            reference_source=REFERENCE,
            reference_symbol="does_not_exist",
            candidate_source=CANDIDATE,
            candidate_symbol="handle",
            cases=_cases(),
            sandbox_mode="disabled",
        )


def test_required_sandbox_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(SandboxUnavailableError):
        replay(
            reference_source=REFERENCE,
            reference_symbol="handle",
            candidate_source=CANDIDATE,
            candidate_symbol="handle",
            cases=_cases(),
            sandbox_mode="required",
        )
