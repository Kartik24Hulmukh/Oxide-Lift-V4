from __future__ import annotations

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]


def test_ci_runs_shadow_e2e_after_installing_bubblewrap() -> None:
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["rust-e2e"]["steps"]
    names = [step.get("name") for step in steps]
    assert "Install bubblewrap" in names
    assert "Verify Phase 2 shadow pipeline with network isolation" in names
    bubblewrap = names.index("Install bubblewrap")
    shadow = names.index("Verify Phase 2 shadow pipeline with network isolation")
    assert bubblewrap < shadow
    assert steps[shadow]["run"] == "bash scripts/run_shadow_e2e.sh"


def test_shadow_e2e_checks_positive_and_negative_signed_outcomes() -> None:
    script = (ROOT / "scripts/run_shadow_e2e.sh").read_text(encoding="utf-8")
    assert "--sandbox required" in script
    assert "shadow receipt verify" in script
    assert "--require-trusted" in script
    assert "shadow canary plan" in script
    assert "shadow canary verify" in script
    assert "divergent_handler.py" in script
    assert "expected-refusal.json" in script
    assert '[[ "$status" -ne 5 ]]' in script
    assert 'network_isolated"] is True' in script
    assert 'automatic_execution"] is False' in script
