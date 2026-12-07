from __future__ import annotations

import pytest

from oxidelift.shadow.event import RawExchange, exchange_to_event
from oxidelift.shadow.spool import BoundedSpool, ResourceBudget


def _event(path: str):
    return exchange_to_event(RawExchange(method="GET", path=path), source="manual")


def test_spool_drops_when_queue_is_full_without_raising() -> None:
    spool = BoundedSpool(ResourceBudget(max_events=2))
    assert spool.offer(_event("/a")) is True
    assert spool.offer(_event("/b")) is True
    assert spool.offer(_event("/c")) is False
    stats = spool.stats()
    assert stats.accepted == 2
    assert stats.dropped_queue_full == 1
    assert len(spool) == 2


def test_spool_drops_oversize_event() -> None:
    spool = BoundedSpool(ResourceBudget(max_events=10, max_event_bytes=1))
    assert spool.offer(_event("/a")) is False
    assert spool.stats().dropped_too_large == 1


def test_spool_drops_invalid_object() -> None:
    spool = BoundedSpool()
    assert spool.offer(object()) is False  # type: ignore[arg-type]
    assert spool.stats().dropped_invalid == 1


def test_overhead_is_measured_and_not_zero_after_work() -> None:
    spool = BoundedSpool()
    spool.observe_request(5_000_000)
    spool.offer(_event("/a"))
    stats = spool.stats()
    assert stats.overhead_ns > 0
    assert stats.observed_ns == 5_000_000
    assert stats.overhead_pct >= 0.0


def test_budget_rejects_impossible_configuration() -> None:
    with pytest.raises(ValueError):
        ResourceBudget(max_events=0)
    with pytest.raises(ValueError):
        ResourceBudget(max_overhead_pct=0.0)


def test_drain_clears_the_spool() -> None:
    spool = BoundedSpool()
    spool.offer(_event("/a"))
    drained = spool.drain()
    assert len(drained) == 1
    assert len(spool) == 0
