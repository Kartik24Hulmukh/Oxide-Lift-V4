from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_repo_hygiene.py"
PINNED_ACTION = "actions/checkout@0123456789abcdef0123456789abcdef01234567"


def _module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_repo_hygiene", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def repo_root(tmp_path: Path) -> Path:
    required = (
        "README.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "AGENTS.md",
        "PHASE.lock",
        "CHANGELOG.md",
        "docs/RELEASE.md",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
    )
    for relative in required:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("Production documentation.\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "oxidelift"\nversion = "1.2.3"\n', encoding="utf-8"
    )
    package = tmp_path / "src/oxidelift"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(
        '__version__ = "1.2.3"\n', encoding="utf-8"
    )
    (tmp_path / "CHANGELOG.md").write_text(
        "## [1.2.3] - Unreleased\n", encoding="utf-8"
    )
    for workflow in ("ci.yml", "release.yml"):
        (tmp_path / ".github/workflows" / workflow).write_text(
            f"steps:\n  - uses: {PINNED_ACTION}\n", encoding="utf-8"
        )
    return tmp_path


def test_repo_hygiene_accepts_consistent_checkout(repo_root: Path) -> None:
    assert _module().check_repo_hygiene(repo_root) == []


def test_repo_hygiene_reports_missing_release_file(repo_root: Path) -> None:
    (repo_root / "SECURITY.md").unlink()

    errors = _module().check_repo_hygiene(repo_root)

    assert any("required release file is missing: SECURITY.md" in error for error in errors)


def test_repo_hygiene_rejects_mismatched_package_versions(repo_root: Path) -> None:
    (repo_root / "src/oxidelift/__init__.py").write_text(
        '__version__ = "1.2.4"\n', encoding="utf-8"
    )

    errors = _module().check_repo_hygiene(repo_root)

    assert any("package version mismatch" in error for error in errors)


def test_repo_hygiene_rejects_inconsistent_changelog(repo_root: Path) -> None:
    (repo_root / "CHANGELOG.md").write_text(
        "## [1.2.2] - 2026-01-02\n", encoding="utf-8"
    )

    errors = _module().check_repo_hygiene(repo_root)

    assert any("exactly one section for 1.2.3" in error for error in errors)


def test_repo_hygiene_rejects_mutable_action_reference(repo_root: Path) -> None:
    workflow = repo_root / ".github/workflows/ci.yml"
    workflow.write_text("steps:\n  - uses: actions/checkout@v4\n", encoding="utf-8")

    errors = _module().check_repo_hygiene(repo_root)

    assert any("40-character commit SHA" in error for error in errors)


def test_repo_hygiene_rejects_placeholder_in_production_docs(repo_root: Path) -> None:
    (repo_root / "docs/RELEASE.md").write_text(
        "Release owner: TBD\n", encoding="utf-8"
    )

    errors = _module().check_repo_hygiene(repo_root)

    assert any("placeholder text 'TBD'" in error for error in errors)


def test_repo_hygiene_cli_reports_success(
    repo_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _module().main(["--root", str(repo_root)]) == 0
    assert "repository hygiene checks passed" in capsys.readouterr().out


def test_repository_passes_repo_hygiene() -> None:
    root = Path(__file__).resolve().parents[1]

    assert _module().check_repo_hygiene(root) == []
