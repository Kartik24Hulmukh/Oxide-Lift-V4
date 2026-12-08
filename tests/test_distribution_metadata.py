"""Keep the emitted core metadata version acceptable to release tooling."""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PINNED_CORE_METADATA_VERSION = "2.4"


def test_wheel_and_sdist_pin_core_metadata_version() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    targets = project["tool"]["hatch"]["build"]["targets"]

    for name in ("wheel", "sdist"):
        assert targets[name]["core-metadata-version"] == PINNED_CORE_METADATA_VERSION, name
