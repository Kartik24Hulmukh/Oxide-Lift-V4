from __future__ import annotations

from pathlib import Path

from oxidelift.xray import scan


def test_xray_ranks_candidates_and_refuses_tiny_ffi_trap() -> None:
    root = Path("examples/python_hotpath")
    findings = scan(root, profile_path=root / "profile.json")
    by_symbol = {item.symbol: item for item in findings}
    assert by_symbol["score_batch"].suitability == "candidate"
    assert by_symbol["score_batch"].estimated_monthly_savings_usd is not None
    assert by_symbol["tiny"].suitability == "refuse"
    assert "ffi-overhead-dominates" in by_symbol["tiny"].hazards
