from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_python_licenses.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_python_licenses", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _run(tmp_path: Path, entries: list[dict[str, str]]) -> int:
    report = tmp_path / "report.json"
    report.write_text(json.dumps(entries), encoding="utf-8")
    result: int = _load().main(["check", str(report)])
    return result


def test_permissive_expressions_pass(tmp_path: Path) -> None:
    entries = [
        {"Name": "cryptography", "License": "Apache-2.0 OR BSD-3-Clause"},
        {"Name": "cffi", "License": "MIT"},
    ]
    assert _run(tmp_path, entries) == 0


@pytest.mark.parametrize(
    "licence",
    ["MIT AND GPL-3.0-only", "AGPL-3.0", "LGPL-2.1-or-later", "SSPL-1.0", "UNKNOWN", ""],
)
def test_copyleft_or_missing_fails(tmp_path: Path, licence: str) -> None:
    assert _run(tmp_path, [{"Name": "bad", "License": licence}]) == 1


def test_empty_report_fails(tmp_path: Path) -> None:
    assert _run(tmp_path, []) == 1
