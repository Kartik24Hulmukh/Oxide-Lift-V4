from __future__ import annotations

import re
from pathlib import Path

from oxidelift.codegen import PYO3_MINIMUM_PATCHED, PYO3_VERSION
from oxidelift.compiler import compile_target


def _as_tuple(version: str) -> tuple[int, ...]:
    parts = [int(part) for part in version.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def test_patched_floor_covers_known_pyo3_advisories() -> None:
    # RUSTSEC-2025-0020 is fixed in 0.24.1; RUSTSEC-2026-0176 and
    # RUSTSEC-2026-0177 are fixed in 0.29.0. The floor must cover all three.
    assert PYO3_MINIMUM_PATCHED >= (0, 29, 0)


def test_pinned_pyo3_is_at_or_above_patched_floor() -> None:
    assert _as_tuple(PYO3_VERSION) >= PYO3_MINIMUM_PATCHED


def test_generated_python_manifest_requests_patched_pyo3(tmp_path: Path) -> None:
    source = tmp_path / "hot.py"
    source.write_text(
        """def score(value: int) -> int:
    return value + 1
""",
        encoding="utf-8",
    )
    output = tmp_path / "generated"
    compile_target(source, "score", "python", output, check=False)
    manifest = (output / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'pyo3\s*=\s*\{\s*version\s*=\s*"([0-9.]+)"', manifest)
    assert match is not None
    assert _as_tuple(match.group(1)) >= PYO3_MINIMUM_PATCHED
