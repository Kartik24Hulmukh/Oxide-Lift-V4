from __future__ import annotations

import importlib.util
import re
from datetime import date
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "validate_release_metadata.py"


def _module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("validate_release_metadata", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _validate(root: Path, tag: str, today: date) -> None:
    _module().validate_release_metadata(root, tag, today=today)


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
    _validate(release_root, "v1.2.3", date(2026, 1, 2))


@pytest.mark.parametrize(
    "tag", ["1.2.3", "v01.2.3", "v1.2", "v1.2.3-01", "v1.2.3+", "v1.2.3-"]
)
def test_release_metadata_rejects_invalid_vsemver_tags(
    release_root: Path, tag: str
) -> None:
    with pytest.raises(ValueError, match="valid vSemVer"):
        _validate(release_root, tag, date(2026, 1, 2))


def test_release_metadata_requires_matching_project_version(release_root: Path) -> None:
    (release_root / "pyproject.toml").write_text(
        '[project]\nname = "oxidelift"\nversion = "1.2.4"\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="project"):
        _validate(release_root, "v1.2.3", date(2026, 1, 2))


def test_release_metadata_requires_matching_module_version(release_root: Path) -> None:
    (release_root / "src/oxidelift/__init__.py").write_text(
        '__version__ = "1.2.4"\n', encoding="utf-8"
    )
    with pytest.raises(ValueError, match="module"):
        _validate(release_root, "v1.2.3", date(2026, 1, 2))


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
        _validate(release_root, "v1.2.3", date(2026, 1, 2))


def test_release_metadata_requires_exact_changelog_section(release_root: Path) -> None:
    (release_root / "CHANGELOG.md").write_text(
        "## [1.2.30] - 2026-01-02\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="exactly one"):
        _validate(release_root, "v1.2.3", date(2026, 1, 2))


def test_release_metadata_cli_reports_failure_without_traceback(
    release_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _module()
    assert module.main(["v9.9.9", "--root", str(release_root)]) == 1
    assert "release metadata validation failed" in capsys.readouterr().err


def test_repository_changelog_has_unreleased_or_dated_0_1_0_section() -> None:
    changelog = (Path(__file__).resolve().parents[1] / "CHANGELOG.md").read_text(
        encoding="utf-8"
    )
    headings = re.findall(r"(?m)^## \[0\.1\.0\] - (.+?)\s*$", changelog)
    assert len(headings) == 1
    assert headings[0] == "Unreleased" or re.fullmatch(
        r"\d{4}-\d{2}-\d{2}", headings[0]
    )
