"""A deliberately wrong candidate used to exercise discrepancy clustering."""

from __future__ import annotations

from typing import Any


def handle(request: Any) -> dict[str, Any]:
    if not isinstance(request, dict):
        raise TypeError("request must be an object")
    values = request.get("values", [])
    return {"count": len(values), "total": 0, "max": None}
