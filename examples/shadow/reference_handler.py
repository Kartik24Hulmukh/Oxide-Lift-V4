"""Reference request handler used by the Phase 2 shadow-replay example.

The handler is a pure function of its request object and performs no I/O, so it
is safe to run inside the required network sandbox.
"""

from __future__ import annotations

from typing import Any


def handle(request: Any) -> dict[str, Any]:
    """Return a small summary of a numeric batch request."""
    if not isinstance(request, dict):
        raise TypeError("request must be an object")
    values = request.get("values", [])
    if not isinstance(values, list) or not all(
        isinstance(value, int) and not isinstance(value, bool) for value in values
    ):
        raise ValueError("values must be a list of integers")
    bias = request.get("bias", 0)
    if not isinstance(bias, int) or isinstance(bias, bool):
        raise ValueError("bias must be an integer")
    total = sum((value * value + bias) for value in values)
    return {"count": len(values), "total": total, "max": max(values) if values else None}
