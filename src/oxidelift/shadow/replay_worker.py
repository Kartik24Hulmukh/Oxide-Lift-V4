"""Protocol worker for Phase 2 offline shadow replay.

The worker receives a JSONL stream containing a JSON request body and emits a
canonical response envelope. It deliberately imports only a local Python module
and has no credential or network configuration.
"""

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


def _load(path: Path, symbol: str) -> Callable[[Any], Any]:
    spec = importlib.util.spec_from_file_location("_oxidelift_shadow_handler", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot import replay handler: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    value: Any = module
    for component in symbol.split("."):
        value = getattr(value, component)
    if not callable(value) or inspect.iscoroutinefunction(value):
        raise TypeError("replay symbol must be a synchronous callable")
    return cast(Callable[[Any], Any], value)


def _execute(function: Callable[[Any], Any], request: Any) -> dict[str, Any]:
    started = time.perf_counter_ns()
    try:
        value = function(request)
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
        print("usage: replay_worker.py SOURCE SYMBOL", file=sys.stderr)
        return 64
    try:
        function = _load(Path(sys.argv[1]), sys.argv[2])
    except BaseException:
        traceback.print_exc(file=sys.stderr)
        return 65
    for line in sys.stdin:
        try:
            envelope = json.loads(line)
            if not isinstance(envelope, dict) or "request" not in envelope:
                raise TypeError("replay envelope must contain a request field")
            result = _execute(function, envelope["request"])
        except BaseException as exc:
            result = {
                "ok": False,
                "exception": {"type": "OxideLiftReplayProtocolError", "message": str(exc)},
                "elapsed_ns": 0,
            }
        print(json.dumps(result, sort_keys=True, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
