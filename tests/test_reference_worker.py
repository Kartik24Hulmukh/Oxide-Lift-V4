from __future__ import annotations

import io
import json
import sys
from pathlib import Path

import pytest

from oxidelift.reference_worker import _execute, _load, main


def test_load_and_execute_reference_function(tmp_path: Path) -> None:
    source = tmp_path / "source.py"
    source.write_text("def add(left, right=0):\n    return left + right\n", encoding="utf-8")
    function = _load(source, "add")
    assert _execute(function, {"args": [2, 3]})["value"] == 5
    result = _execute(function, {"kwargs": {"left": 2}})
    assert result["value"] == 2


def test_load_rejects_non_sync_or_non_callable_symbols(tmp_path: Path) -> None:
    source = tmp_path / "source.py"
    source.write_text(
        "async def async_fn():\n    return 1\n\ndef generator():\n    yield 1\n",
        encoding="utf-8",
    )
    with pytest.raises(TypeError, match="synchronous callable"):
        _load(source, "async_fn")
    with pytest.raises(TypeError, match="synchronous callable"):
        _load(source, "generator")
    with pytest.raises(AttributeError):
        _load(source, "missing")


def test_execute_reports_bad_inputs_exceptions_and_non_json_results() -> None:
    def function(value):
        if value == "error":
            raise ValueError("bad value")
        if value == "nan":
            return float("nan")
        return value

    assert _execute(function, [])["exception"]["type"] == "TypeError"
    assert _execute(function, {"args": None})["exception"]["type"] == "TypeError"
    assert _execute(function, {"args": ["error"]})["exception"]["message"] == "bad value"
    assert _execute(function, {"args": ["nan"]})["exception"]["type"] == "ValueError"
    assert _execute(function, {"args": [1]})["value"] == 1


def test_worker_main_validates_arguments_and_processes_jsonl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "source.py"
    source.write_text("def add(value):\n    return value + 1\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["reference_worker.py"])
    assert main() == 64
    assert "usage:" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", ["reference_worker.py", str(source), "missing"])
    assert main() == 65
    assert capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", ["reference_worker.py", str(source), "add"])
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO('{"args":[4]}\nnot-json\n{"args":null}\n'),
    )
    assert main() == 0
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert lines[0]["value"] == 5
    assert lines[1]["exception"]["type"] == "OxideLiftProtocolError"
    assert lines[2]["exception"]["type"] == "TypeError"
