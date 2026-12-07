"""A bounded, fail-open spool for shadow events.

The production request path must never block, retry or fail because shadow work
failed. Every public method here swallows its own errors and records a drop
instead of raising.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass
from typing import Any

from oxidelift.shadow.event import ShadowEvent
from oxidelift.util import canonical_json


@dataclass(frozen=True, slots=True)
class ResourceBudget:
    """Hard limits that protect the production path from shadow work."""

    max_events: int = 1000
    max_event_bytes: int = 1024 * 1024
    max_total_bytes: int = 256 * 1024 * 1024
    max_overhead_pct: float = 2.0

    def __post_init__(self) -> None:
        if self.max_events < 1:
            raise ValueError("max_events must be at least 1")
        if self.max_event_bytes < 1:
            raise ValueError("max_event_bytes must be at least 1")
        if self.max_total_bytes < self.max_event_bytes:
            raise ValueError("max_total_bytes must be at least max_event_bytes")
        if not 0.0 < self.max_overhead_pct <= 10.0:
            raise ValueError("max_overhead_pct must be greater than 0 and at most 10")


@dataclass(frozen=True, slots=True)
class SpoolStats:
    """Counters describing what the spool accepted and what it dropped."""

    accepted: int
    dropped_queue_full: int
    dropped_too_large: int
    dropped_invalid: int
    bytes_held: int
    overhead_ns: int
    observed_ns: int

    @property
    def dropped(self) -> int:
        return self.dropped_queue_full + self.dropped_too_large + self.dropped_invalid

    @property
    def overhead_pct(self) -> float:
        """Measured collector overhead. Never reported as zero when work was done."""
        if self.observed_ns <= 0:
            return 0.0
        return round(self.overhead_ns / self.observed_ns * 100.0, 6)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "dropped": self.dropped,
            "dropped_queue_full": self.dropped_queue_full,
            "dropped_too_large": self.dropped_too_large,
            "dropped_invalid": self.dropped_invalid,
            "bytes_held": self.bytes_held,
            "overhead_ns": self.overhead_ns,
            "observed_ns": self.observed_ns,
            "overhead_pct": self.overhead_pct,
        }


class BoundedSpool:
    """Hold at most ``budget.max_events`` shadow events, dropping the rest."""

    def __init__(self, budget: ResourceBudget | None = None) -> None:
        self._budget = budget or ResourceBudget()
        self._events: deque[ShadowEvent] = deque()
        self._sizes: deque[int] = deque()
        self._bytes_held = 0
        self._accepted = 0
        self._dropped_queue_full = 0
        self._dropped_too_large = 0
        self._dropped_invalid = 0
        self._overhead_ns = 0
        self._observed_ns = 0

    @property
    def budget(self) -> ResourceBudget:
        return self._budget

    def __len__(self) -> int:
        return len(self._events)

    def observe_request(self, duration_ns: int) -> None:
        """Record production work so overhead can be expressed as a percentage."""
        if duration_ns > 0:
            self._observed_ns += duration_ns

    def offer(self, event: ShadowEvent) -> bool:
        """Try to accept an event. Returns False instead of raising on any failure."""
        started = time.perf_counter_ns()
        try:
            if not isinstance(event, ShadowEvent):
                self._dropped_invalid += 1
                return False
            size = len(canonical_json(event.to_dict()).encode("ascii"))
            if size > self._budget.max_event_bytes:
                self._dropped_too_large += 1
                return False
            if (
                len(self._events) >= self._budget.max_events
                or self._bytes_held + size > self._budget.max_total_bytes
            ):
                self._dropped_queue_full += 1
                return False
            self._events.append(event)
            self._sizes.append(size)
            self._bytes_held += size
            self._accepted += 1
            return True
        except Exception:
            self._dropped_invalid += 1
            return False
        finally:
            self._overhead_ns += max(time.perf_counter_ns() - started, 1)

    def drain(self) -> list[ShadowEvent]:
        """Remove and return every held event."""
        events = list(self._events)
        self._events.clear()
        self._sizes.clear()
        self._bytes_held = 0
        return events

    def within_budget(self) -> bool:
        """Return True while measured overhead stays inside the configured budget."""
        return self.stats().overhead_pct <= self._budget.max_overhead_pct

    def stats(self) -> SpoolStats:
        return SpoolStats(
            accepted=self._accepted,
            dropped_queue_full=self._dropped_queue_full,
            dropped_too_large=self._dropped_too_large,
            dropped_invalid=self._dropped_invalid,
            bytes_held=self._bytes_held,
            overhead_ns=self._overhead_ns,
            observed_ns=self._observed_ns,
        )
