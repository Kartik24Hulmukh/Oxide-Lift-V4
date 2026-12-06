from __future__ import annotations

import ast
import tomllib
from pathlib import Path


def _package_version(init_file: Path) -> str:
    tree = ast.parse(init_file.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__version__"
            for target in node.targets
        ):
            value = ast.literal_eval(node.value)
            if isinstance(value, str):
                return value
    raise AssertionError("src/oxidelift/__init__.py must define a string __version__")


def test_package_versions_match() -> None:
    root = Path(__file__).resolve().parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert _package_version(root / "src/oxidelift/__init__.py") == project["project"]["version"]
