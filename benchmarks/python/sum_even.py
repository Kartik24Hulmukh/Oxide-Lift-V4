from __future__ import annotations


def sum_even(values: list[int]) -> int:
    total: int = 0
    for value in values:
        if value % 2 == 0:
            total += value
    return total
