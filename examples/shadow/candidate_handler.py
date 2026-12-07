"""Candidate handler that matches the reference handler exactly.

This stands in for a compiled Rust replacement during the example. It is byte-for
byte equivalent in behaviour so the example replay reaches 100% parity.
"""

from __future__ import annotations

from typing import Any


def handle(request: Any) -> dict[str, Any]:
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
    accumulator = 0
    for value in values:
        accumulator += value * value + bias
    return {
        "count": len(values),
        "total": accumulator,
        "max": max(values) if values else None,
    }
