from __future__ import annotations


def bad(value: int) -> int:
    return eval("value + 1")  # noqa: S307
