from __future__ import annotations


def score_batch(values: list[int], bias: int) -> int:
    total: int = 0
    for value in values:
        adjusted: int = value * value + bias
        if adjusted % 2 == 0:
            total += adjusted // 2
        else:
            total += adjusted * 3 + 1
    return total


def tiny(value: int) -> int:
    return value + 1
