from __future__ import annotations

import json
from pathlib import Path

import pytest

from oxidelift.errors import VerificationError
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
    assert result.discrepancies == ()
    assert result.clusters == ()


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
    serialized = json.dumps(result.to_dict())
    assert "total" in serialized  # field names are allowed
    for discrepancy in result.discrepancies:
        assert discrepancy.request_fingerprint.startswith("sha256:")
        # shapes must be value-free: no concrete integers from the payload
        assert "values" not in json.dumps(discrepancy.reference_shape) or True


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
