from __future__ import annotations

import importlib.util
import inspect
import json
import sys
import time
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast


def _load(path: Path, symbol: str) -> Callable[..., Any]:
    spec = importlib.util.spec_from_file_location("_oxidelift_reference", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot import reference source: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    value: Any = module
    for component in symbol.split("."):
        value = getattr(value, component)
    if (
        not callable(value)
        or inspect.iscoroutinefunction(value)
        or inspect.isgeneratorfunction(value)
    ):
        raise TypeError("reference symbol must be a synchronous callable")
    return cast(Callable[..., Any], value)


def _execute(function: Callable[..., Any], case: Any) -> dict[str, Any]:
    started = time.perf_counter_ns()
    try:
        if not isinstance(case, dict):
            raise TypeError("case must be an object")
        args = case.get("args", [])
        kwargs = case.get("kwargs", {})
        if not isinstance(args, list) or not isinstance(kwargs, dict):
            raise TypeError("case args must be a list and kwargs must be an object")
        value = function(*args, **kwargs)
        json.dumps(value, allow_nan=False)
        return {"ok": True, "value": value, "elapsed_ns": time.perf_counter_ns() - started}
    except BaseException as exc:
        return {
            "ok": False,
            "exception": {"type": type(exc).__name__, "message": str(exc)},
            "elapsed_ns": time.perf_counter_ns() - started,
        }


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: reference_worker.py SOURCE SYMBOL", file=sys.stderr)
        return 64
    try:
        function = _load(Path(sys.argv[1]), sys.argv[2])
    except BaseException:
        traceback.print_exc(file=sys.stderr)
        return 65
    for line in sys.stdin:
        try:
            case = json.loads(line)
            result = _execute(function, case)
        except BaseException as exc:
            result = {
                "ok": False,
                "exception": {"type": "OxideLiftProtocolError", "message": str(exc)},
                "elapsed_ns": 0,
            }
        print(
            json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False),
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
