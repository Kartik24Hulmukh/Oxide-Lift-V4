from __future__ import annotations

import ast
import os
import re
import sys
from datetime import date
from pathlib import Path
from typing import NoReturn

import tomllib

SEMVER_TAG = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:[.-][0-9A-Za-z]+)*$")


def _fail(message: str) -> NoReturn:
    raise SystemExit(message)


def _package_version(path: Path) -> str:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__version__"
            for target in node.targets
        ):
            value = ast.literal_eval(node.value)
            if isinstance(value, str):
                return value
    _fail(f"{path} has no string __version__ assignment")


def validate_release_metadata(root: Path, tag: str, *, today: date | None = None) -> str:
    if not SEMVER_TAG.fullmatch(tag):
        _fail(f"invalid release tag: {tag!r}")

    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    project_version = project["project"]["version"]
    package_version = _package_version(root / "src/oxidelift/__init__.py")
    expected_tag = f"v{project_version}"
    if tag != expected_tag or package_version != project_version:
        _fail(
            "release version mismatch: "
            f"tag={tag!r}, project={project_version!r}, package={package_version!r}"
        )

    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = re.search(
        rf"^## \[{re.escape(project_version)}\] - (?P<released>[^\n]+)$",
        changelog,
        flags=re.MULTILINE,
    )
    if heading is None:
        _fail(f"CHANGELOG.md has no dated section for {project_version}")
    released_text = heading.group("released").strip()
    if released_text.casefold() == "unreleased":
        _fail(f"CHANGELOG.md still marks {project_version} as Unreleased")
    try:
        released = date.fromisoformat(released_text)
    except ValueError:
        _fail(f"CHANGELOG.md release date is not ISO YYYY-MM-DD: {released_text!r}")
    effective_today = date.today() if today is None else today
    if released > effective_today:
        _fail(f"CHANGELOG.md release date {released} is in the future")
    return project_version


def main() -> int:
    tag = os.environ.get("RELEASE_TAG") or (sys.argv[1] if len(sys.argv) == 2 else "")
    if not tag:
        _fail("RELEASE_TAG or one tag argument is required")
    version = validate_release_metadata(Path.cwd(), tag)
    print(f"validated release metadata for v{version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
