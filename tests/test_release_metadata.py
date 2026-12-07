from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from scripts.validate_release_metadata import validate_release_metadata


@pytest.fixture
def release_root(tmp_path: Path) -> Path:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "oxidelift"\nversion = "1.2.3"\n', encoding="utf-8"
    )
    package = tmp_path / "src/oxidelift"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text('__version__ = "1.2.3"\n', encoding="utf-8")
    (tmp_path / "CHANGELOG.md").write_text(
        "## [1.2.3] - 2026-01-02\n\nRelease notes.\n", encoding="utf-8"
    )
    return tmp_path


def test_release_metadata_accepts_matching_version_and_dated_changelog(
    release_root: Path,
) -> None:
    validate_release_metadata(release_root, "v1.2.3", today=date(2026, 1, 2))


@pytest.mark.parametrize(
    "tag", ["1.2.3", "v01.2.3", "v1.2", "v1.2.3-01", "v1.2.3+", "v1.2.3-"]
)
def test_release_metadata_rejects_invalid_vsemver_tags(
    release_root: Path, tag: str
) -> None:
    with pytest.raises(ValueError, match="valid vSemVer"):
        validate_release_metadata(release_root, tag, today=date(2026, 1, 2))


def test_release_metadata_requires_matching_project_version(release_root: Path) -> None:
    (release_root / "pyproject.toml").write_text(
        '[project]\nname = "oxidelift"\nversion = "1.2.4"\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="project"):
        validate_release_metadata(release_root, "v1.2.3", today=date(2026, 1, 2))


def test_release_metadata_requires_matching_module_version(release_root: Path) -> None:
    (release_root / "src/oxidelift/__init__.py").write_text(
        '__version__ = "1.2.4"\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="module"):
        validate_release_metadata(release_root, "v1.2.3", today=date(2026, 1, 2))


@pytest.mark.parametrize(
    ("section", "message"),
    [
        ("Unreleased", "ISO YYYY-MM-DD"),
        ("2026-1-02", "ISO YYYY-MM-DD"),
        ("2026-02-30", "invalid date"),
        ("2026-01-03", "future"),
    ],
)
def test_release_metadata_requires_valid_nonfuture_changelog_date(
    release_root: Path, section: str, message: str
) -> None:
    (release_root / "CHANGELOG.md").write_text(
        f"## [1.2.3] - {section}\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match=message):
        validate_release_metadata(release_root, "v1.2.3", today=date(2026, 1, 2))


def test_release_metadata_requires_exact_changelog_section(release_root: Path) -> None:
    (release_root / "CHANGELOG.md").write_text(
        "## [1.2.30] - 2026-01-02\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="exactly one"):
        validate_release_metadata(release_root, "v1.2.3", today=date(2026, 1, 2))
