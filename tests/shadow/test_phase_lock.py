"""Phase 2 governance regression tests."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _phase_lock() -> dict[str, str]:
    values: dict[str, str] = {}
    for line in (ROOT / "PHASE.lock").read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


def test_phase_lock_authorizes_phase_two() -> None:
    lock = _phase_lock()
    assert lock["PHASE"] == "2"
    assert lock["UNLOCKED_BY"] == "founder"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", lock["UNLOCKED_AT"])
    assert "shadow-offline-replay" in lock["SCOPE"]


def test_phase_three_capabilities_are_not_implemented() -> None:
    lock = _phase_lock()
    for forbidden in ("c-to-rust", "rea", "r2c2", "abi-extraction"):
        assert forbidden not in lock["SCOPE"].lower()
    sources = list((ROOT / "src/oxidelift").rglob("*.py"))
    assert sources
    joined = "\n".join(path.read_text(encoding="utf-8") for path in sources)
    for forbidden in ("R2C2", "def migrate_c_source", "extract_abi"):
        assert forbidden not in joined


def test_no_module_claims_zero_overhead() -> None:
    sources = list((ROOT / "src/oxidelift").rglob("*.py"))
    joined = "\n".join(path.read_text(encoding="utf-8") for path in sources).lower()
    for claim in ("zero overhead", "0.000ms", "no overhead"):
        assert claim not in joined
