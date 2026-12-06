from __future__ import annotations

from pathlib import Path

import pytest

from oxidelift.errors import SandboxUnavailableError
from oxidelift.verifier import verify


def _candidate(path: Path, expression: str) -> None:
    path.write_text(
        f'''#!/usr/bin/env python3
from __future__ import annotations
import json, sys, time
for line in sys.stdin:
    case=json.loads(line)
    start=time.perf_counter_ns()
    args=case.get("args", [])
    kwargs=case.get("kwargs", {{}})
    values=kwargs.get("values", args[0] if args else [])
    bias=kwargs.get("bias", args[1] if len(args) > 1 else 0)
    value={expression}
    elapsed=time.perf_counter_ns()-start
    result={{"ok":True,"value":value,"elapsed_ns":elapsed}}
    print(json.dumps(result), flush=True)
''',
        encoding="utf-8",
    )
    path.chmod(0o755)


def test_verifier_detects_full_parity(tmp_path: Path) -> None:
    candidate = tmp_path / "candidate.py"
    _candidate(
        candidate,
        "sum(((v*v+bias)//2 if (v*v+bias)%2==0 else (v*v+bias)*3+1) for v in values)",
    )
    result = verify(
        runtime="python",
        source=Path("examples/python_hotpath/hotpath.py"),
        symbol="score_batch",
        candidate=candidate,
        inputs=Path("examples/python_hotpath/cases.jsonl"),
        sandbox_mode="disabled",
    )
    assert result.parity_pct == 100.0
    assert result.counterexample is None


def test_verifier_returns_counterexample_on_mismatch(tmp_path: Path) -> None:
    candidate = tmp_path / "candidate.py"
    _candidate(candidate, "0")
    result = verify(
        runtime="python",
        source=Path("examples/python_hotpath/hotpath.py"),
        symbol="score_batch",
        candidate=candidate,
        inputs=Path("examples/python_hotpath/cases.jsonl"),
        sandbox_mode="disabled",
    )
    assert result.parity_pct < 100.0
    assert result.counterexample is not None


def test_required_sandbox_fails_closed_without_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    candidate = tmp_path / "candidate.py"
    _candidate(candidate, "0")
    with pytest.raises(SandboxUnavailableError):
        verify(
            runtime="python",
            source=Path("examples/python_hotpath/hotpath.py"),
            symbol="score_batch",
            candidate=candidate,
            inputs=Path("examples/python_hotpath/cases.jsonl"),
            sandbox_mode="required",
        )
