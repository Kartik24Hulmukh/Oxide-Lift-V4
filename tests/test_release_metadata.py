from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from scripts.check_release_metadata import validate_release_metadata


def _release_tree(tmp_path: Path, changelog_date: str = "2026-12-07") -> Path:
    (tmp_path / "src/oxidelift").mkdir(parents=True)
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "oxidelift"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "src/oxidelift/__init__.py").write_text(
        '__version__ = "0.1.0"\n', encoding="utf-8"
    )
    (tmp_path / "CHANGELOG.md").write_text(
        f"# Changelog\n\n## [0.1.0] - {changelog_date}\n", encoding="utf-8"
    )
    return tmp_path


def test_release_metadata_accepts_matching_dated_release(tmp_path: Path) -> None:
    root = _release_tree(tmp_path)
    assert validate_release_metadata(root, "v0.1.0", today=date(2026, 12, 7)) == "0.1.0"


@pytest.mark.parametrize(
    ("tag", "release_date", "message"),
    [
        ("0.1.0", "2026-12-07", "invalid release tag"),
        ("v0.1.1", "2026-12-07", "release version mismatch"),
        ("v0.1.0", "Unreleased", "still marks 0.1.0 as Unreleased"),
        ("v0.1.0", "07-12-2026", "not ISO YYYY-MM-DD"),
        ("v0.1.0", "2026-12-08", "is in the future"),
    ],
)
def test_release_metadata_fails_closed(
    tmp_path: Path, tag: str, release_date: str, message: str
) -> None:
    root = _release_tree(tmp_path, release_date)
    with pytest.raises(SystemExit, match=message):
        validate_release_metadata(root, tag, today=date(2026, 12, 7))
