from __future__ import annotations

import json

import pytest

from oxidelift.shadow.event import (
    RawExchange,
    exchange_to_event,
    normalize_method,
    normalize_route,
)


def test_route_normalization_strips_identifiers() -> None:
    assert normalize_route("/users/12345/orders/987") == "/users/{int}/orders/{int}"
    assert (
        normalize_route("/v1/users/3fa85f64-5717-4562-b3fc-2c963f66afa6")
        == "/v1/users/{uuid}"
    )
    assert normalize_route("https://api.example.com/a/b?q=1") == "/a/b"


def test_route_normalization_preserves_static_sensitive_vocabulary() -> None:
    assert normalize_route("/v1/tokens/refresh") == "/v1/tokens/refresh"
    assert normalize_route("/v1/mailboxes/inbox") == "/v1/mailboxes/inbox"
    assert normalize_route("/password/reset") == "/password/reset"
    assert normalize_route("/api-keys/rotate") == "/api-keys/rotate"


def test_route_normalization_collapses_value_like_tokens() -> None:
    assert normalize_route("/sessions/aB3_dE6_gH9_jK2_mN5_qR8x") == "/sessions/{opaque}"
    assert (
        normalize_route("/sessions/abcdefgh.ijklmnop.qrstuvwx")
        == "/sessions/{opaque}"
    )
    assert normalize_route("/users/alice@example.test") == "/users/{opaque}"
    assert (
        normalize_route("/secrets/FAKE_SECRET_DO_NOT_USE_ROUTE_TOKEN")
        == "/secrets/{opaque}"
    )


def test_route_normalization_keeps_token_boundary_conservative() -> None:
    # The token heuristic starts at 24 characters and needs mixed classes.
    assert normalize_route("/sessions/aB3_dE6_gH9_jK2_mN5_qR8") == (
        "/sessions/ab3_de6_gh9_jk2_mn5_qr8"
    )
    assert normalize_route("/releases/abcdefghijklmnopqrstuvwxyz") == (
        "/releases/abcdefghijklmnopqrstuvwxyz"
    )


def test_method_normalization() -> None:
    assert normalize_method("post") == "POST"
    assert normalize_method("BREW") == "UNKNOWN"


def test_event_contains_no_raw_payload() -> None:
    exchange = RawExchange(
        method="POST",
        path="/login",
        status=200,
        duration_ns=1_500_000,
        request_body={"email": "a@b.co", "password": "hunter2"},
        response_body={"token": "abc.def.ghi"},
        request_content_type="application/json",
        response_content_type="application/json",
        request_bytes=48,
        response_bytes=64,
    )
    event = exchange_to_event(exchange, source="har")
    serialized = json.dumps(event.to_dict())
    assert "hunter2" not in serialized
    assert "abc.def.ghi" not in serialized
    assert "a@b.co" not in serialized
    assert event.request_fingerprint.startswith("sha256:")
    assert event.status_class == "2xx"


def test_repr_does_not_leak_bodies() -> None:
    exchange = RawExchange(method="POST", path="/p", request_body={"secret": "x"})
    assert "secret" not in repr(exchange)
    assert "<redacted>" in repr(exchange)


def test_unknown_source_is_rejected() -> None:
    with pytest.raises(ValueError, match="unsupported shadow source"):
        exchange_to_event(RawExchange(method="GET", path="/"), source="spy")
