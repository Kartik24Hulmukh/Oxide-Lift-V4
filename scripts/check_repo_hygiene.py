"""Check release-critical files and repository policies that are visible in a checkout."""

from __future__ import annotations

import argparse
import ast
import re
import sys
import tomllib
from datetime import date
from pathlib import Path

REQUIRED_FILES = (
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
VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
ACTION_USE = re.compile(
    r"""^\s*(?:-\s*)?uses\s*:\s*["']?([^\s"'#]+)""", re.MULTILINE
)
PLACEHOLDER = re.compile(
    r"\b(?:TODO|TBD|FIXME|PLACEHOLDER)\b"
    r"|\bCOMING\s+SOON\b"
    r"|\b(?:INSERT|REPLACE)\s+(?:TEXT|HERE|ME|WITH)\b",
    re.IGNORECASE,
)


def _module_version(path: Path) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    values = [
        ast.literal_eval(node.value)
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "__version__"
            for target in node.targets
        )
    ]
    if len(values) != 1 or not isinstance(values[0], str):
        raise ValueError(f"{path}: expected exactly one string __version__ assignment")
    return values[0]


def _check_versions(root: Path) -> list[str]:
    try:
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        name = project["project"]["name"]
        project_version = project["project"]["version"]
        module_version = _module_version(root / "src/oxidelift/__init__.py")
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError, SyntaxError, ValueError) as exc:
        return [f"could not read package version metadata: {exc}"]

    errors = []
    if name != "oxidelift":
        errors.append(f"pyproject.toml project name must be 'oxidelift', not {name!r}")
    for label, version in (("project", project_version), ("module", module_version)):
        if not isinstance(version, str) or not VERSION.fullmatch(version):
            errors.append(f"{label} version {version!r} is not valid SemVer")
    if project_version != module_version:
        errors.append(
            f"package version mismatch: pyproject.toml={project_version!r}, "
            f"module={module_version!r}"
        )
    if not isinstance(project_version, str) or not VERSION.fullmatch(project_version):
        return errors

    changelog = root / "CHANGELOG.md"
    try:
        contents = changelog.read_text(encoding="utf-8")
    except OSError as exc:
        return [*errors, f"could not read {changelog}: {exc}"]
    headings = re.findall(
        rf"(?m)^## \[{re.escape(project_version)}\] - ([^\r\n]+)$", contents
    )
    if len(headings) != 1:
        errors.append(
            f"CHANGELOG.md must contain exactly one section for {project_version}"
        )
    elif headings[0] != "Unreleased":
        try:
            release_date = date.fromisoformat(headings[0])
        except ValueError:
            errors.append(
                f"CHANGELOG.md section for {project_version} must be Unreleased "
                "or use an ISO YYYY-MM-DD date"
            )
        else:
            if release_date.isoformat() != headings[0]:
                errors.append(
                    f"CHANGELOG.md section for {project_version} must use an ISO date"
                )
            elif release_date > date.today():
                errors.append(
                    f"CHANGELOG.md section for {project_version} has a future date"
                )
    return errors


def _check_workflow_pins(root: Path) -> list[str]:
    workflows = root / ".github/workflows"
    if not workflows.is_dir():
        return [".github/workflows directory is missing"]
    errors = []
    for path in sorted((*workflows.rglob("*.yml"), *workflows.rglob("*.yaml"))):
        try:
            contents = path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"could not read {path.relative_to(root)}: {exc}")
            continue
        for match in ACTION_USE.finditer(contents):
            reference = match.group(1)
            if reference.startswith("./"):
                continue
            if not re.fullmatch(r"[^/@\s]+/[^@\s]+@[0-9a-fA-F]{40}", reference):
                line = contents.count("\n", 0, match.start()) + 1
                errors.append(
                    f"{path.relative_to(root)}:{line}: action reference must use a "
                    f"40-character commit SHA, not {reference!r}"
                )
    return errors


def _check_documentation_placeholders(root: Path) -> list[str]:
    paths = {
        *(root / relative for relative in REQUIRED_FILES if relative.endswith(".md")),
        root / ".github/pull_request_template.md",
        *root.joinpath("docs").rglob("*.md"),
    }
    errors = []
    for path in sorted(paths):
        if not path.is_file():
            continue
        try:
            contents = path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"could not read {path.relative_to(root)}: {exc}")
            continue
        for match in PLACEHOLDER.finditer(contents):
            line = contents.count("\n", 0, match.start()) + 1
            errors.append(
                f"{path.relative_to(root)}:{line}: production documentation contains "
                f"placeholder text {match.group(0)!r}"
            )
    return errors


def check_repo_hygiene(root: Path) -> list[str]:
    """Return repository hygiene findings; an empty list means all checks passed."""
    errors = [
        f"required release file is missing: {relative}"
        for relative in REQUIRED_FILES
        if not (root / relative).is_file()
    ]
    if (root / "pyproject.toml").is_file() and (
        root / "src/oxidelift/__init__.py"
    ).is_file():
        errors.extend(_check_versions(root))
    else:
        errors.append("pyproject.toml and src/oxidelift/__init__.py are required")
    errors.extend(_check_workflow_pins(root))
    errors.extend(_check_documentation_placeholders(root))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root (defaults to the script's repository)",
    )
    args = parser.parse_args(argv)
    errors = check_repo_hygiene(args.root)
    if errors:
        for error in errors:
            print(f"repo hygiene check failed: {error}", file=sys.stderr)
        return 1
    print("repository hygiene checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
