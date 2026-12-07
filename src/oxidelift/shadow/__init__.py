"""Phase 2 shadow-traffic foundation.

Every module in this package obeys the Phase 2 data boundary: raw request and
response payloads may exist only in bounded process memory while they are being
transformed or replayed, and never enter persisted evidence.
"""

from __future__ import annotations

__all__ = ["adapters", "event", "fingerprint", "spool"]
