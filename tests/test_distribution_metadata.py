"""Keep the built distributions acceptable to release tooling."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PINNED_CORE_METADATA_VERSION = "2.4"


def _build_targets() -> dict[str, Any]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    targets: dict[str, Any] = project["tool"]["hatch"]["build"]["targets"]
    return targets


def test_wheel_and_sdist_pin_core_metadata_version() -> None:
    targets = _build_targets()

    for name in ("wheel", "sdist"):
        assert targets[name]["core-metadata-version"] == PINNED_CORE_METADATA_VERSION, name


def test_sdist_ships_the_whole_scripts_directory() -> None:
    include = _build_targets()["sdist"]["include"]

    assert "scripts" in include
    assert not [entry for entry in include if entry.startswith("scripts/")]
