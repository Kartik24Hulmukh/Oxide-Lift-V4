"""Fail closed unless release tag, package versions, and changelog agree."""

from __future__ import annotations

import argparse
import ast
import re
import sys
import tomllib
from datetime import date
from pathlib import Path

SEMVER = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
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


def validate_release_metadata(
    root: Path, tag: str, today: date | None = None
) -> None:
    if not tag.startswith("v") or not SEMVER.fullmatch(tag[1:]):
        raise ValueError(f"release tag {tag!r} is not a valid vSemVer tag")
    tag_version = tag[1:]
    try:
        project_version = tomllib.loads(
            (root / "pyproject.toml").read_text(encoding="utf-8")
        )["project"]["version"]
        module_version = _module_version(root / "src/oxidelift/__init__.py")
    except (OSError, KeyError, TypeError, tomllib.TOMLDecodeError, SyntaxError) as exc:
        raise ValueError(f"could not read release version metadata: {exc}") from exc

    for label, version in (
        ("project", project_version),
        ("module", module_version),
    ):
        if not isinstance(version, str) or not SEMVER.fullmatch(version):
            raise ValueError(f"{label} version {version!r} is not valid SemVer")
        if version != tag_version:
            raise ValueError(
                f"release version mismatch: tag={tag!r}, {label}={version!r}"
            )

    changelog = root / "CHANGELOG.md"
    try:
        contents = changelog.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"could not read {changelog}: {exc}") from exc
    heading = re.compile(
        rf"^## \[{re.escape(tag_version)}\] - ([^\r\n]+)$", re.MULTILINE
    )
    matches = heading.findall(contents)
    if len(matches) != 1:
        raise ValueError(
            f"CHANGELOG.md must contain exactly one dated section for {tag_version}"
        )
    release_date = matches[0]
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", release_date):
        raise ValueError(
            f"CHANGELOG.md section for {tag_version} must use an ISO YYYY-MM-DD date, "
            f"not {release_date!r}"
        )
    try:
        parsed_date = date.fromisoformat(release_date)
    except ValueError as exc:
        raise ValueError(
            f"CHANGELOG.md section for {tag_version} has invalid date {release_date!r}"
        ) from exc
    if parsed_date.isoformat() != release_date:
        raise ValueError(
            f"CHANGELOG.md section for {tag_version} must use an ISO YYYY-MM-DD date"
        )
    if parsed_date > (today or date.today()):
        raise ValueError(
            f"CHANGELOG.md release date {release_date} is in the future"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="release tag, for example v0.1.0")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="repository root (defaults to the script's repository)",
    )
    args = parser.parse_args(argv)
    try:
        validate_release_metadata(args.root, args.tag)
    except ValueError as exc:
        print(f"release metadata validation failed: {exc}", file=sys.stderr)
        return 1
    print(f"release metadata validated for {args.tag}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
