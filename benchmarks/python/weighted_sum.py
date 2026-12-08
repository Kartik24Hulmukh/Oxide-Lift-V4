from __future__ import annotations


def weighted_sum(values: list[int], multiplier: int, bias: int) -> int:
    total: int = 0
    for value in values:
        total += value * multiplier + bias
    return total
