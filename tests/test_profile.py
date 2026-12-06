from __future__ import annotations

import cProfile
import json
import pstats
from pathlib import Path

import pytest

from oxidelift.profile import (
    ProfileData,
    ProfileSample,
    _custom_json,
    _speedscope,
    load_profile,
    match_sample,
)


def test_custom_profile_normalizes_invalid_and_missing_values() -> None:
    data = _custom_json(
        {
            "samples": [
                {"symbol": "pkg:f", "calls": 0, "self_seconds": -1},
                {"symbol": "pkg:g", "calls": 2, "self_seconds": 0.3},
            ]
        }
    )
    assert data.samples[0].calls == 1
    assert data.samples[0].self_seconds == 0
    assert data.total_seconds == pytest.approx(0.3)


def test_custom_profile_rejects_malformed_samples() -> None:
    with pytest.raises(ValueError):
        _custom_json({"samples": "invalid"})
    with pytest.raises(ValueError):
        _custom_json({"samples": [{}]})


def test_speedscope_converts_units_and_matches_symbols() -> None:
    data = _speedscope(
        {
            "$schema": "https://www.speedscope.app/file-format-schema.json",
            "shared": {"frames": [{"name": "work"}]},
            "profiles": [
                {
                    "type": "sampled",
                    "unit": "milliseconds",
                    "samples": [[0], [0], []],
                    "weights": [20, 30, 50],
                }
            ],
        }
    )
    assert data.total_seconds == pytest.approx(0.05)
    assert data.samples[0].self_seconds == pytest.approx(0.05)
    assert match_sample("pkg.work", data.samples) == data.samples[0]
    assert match_sample("missing", data.samples) is None


def test_load_profile_handles_json_and_cprofile(tmp_path: Path) -> None:
    json_path = tmp_path / "profile.json"
    json_path.write_text(json.dumps({"samples": [], "total_seconds": 1}), encoding="utf-8")
    assert load_profile(json_path).total_seconds == 1
    profile_path = tmp_path / "profile.prof"
    profiler = cProfile.Profile()
    profiler.enable()
    sum(range(10))
    profiler.disable()
    profiler.dump_stats(str(profile_path))
    loaded = load_profile(profile_path)
    assert loaded.samples
    assert isinstance(pstats.Stats(str(profile_path)).total_tt, float)


def test_profile_sample_milliseconds_per_call() -> None:
    sample = ProfileSample("f", 0.5, 1.0, 2)
    assert sample.milliseconds_per_call == 250
    assert ProfileData((sample,), 1.0).samples == (sample,)
