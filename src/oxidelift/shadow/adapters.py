"""Offline ingestion adapters for OpenTelemetry and HAR captures.

These are the first production-usable Phase 2 capture paths because they need no
privileged kernel component. Every malformed record is dropped with a warning
rather than raising, so a bad export can never break ingestion.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from oxidelift.shadow.event import RawExchange, ShadowEvent, exchange_to_event

MAX_BODY_BYTES: Final = 1024 * 1024
MAX_INPUT_BYTES: Final = 64 * 1024 * 1024

_METHOD_KEYS: Final = ("http.request.method", "http.method")
_PATH_KEYS: Final = ("url.path", "http.target", "http.route", "http.url")
_STATUS_KEYS: Final = ("http.response.status_code", "http.status_code")


@dataclass(slots=True)
class IngestResult:
    """Events produced by an adapter, plus why anything was skipped."""

    events: list[ShadowEvent] = field(default_factory=list)
    exchanges: list[RawExchange] = field(default_factory=list)
    dropped: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "events": [event.to_dict() for event in self.events],
            "dropped": self.dropped,
            "warnings": self.warnings[:50],
        }


def load_json(path: Path, *, max_bytes: int = MAX_INPUT_BYTES) -> Any:
    """Read a bounded JSON document from disk."""
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"input file exceeds {max_bytes} bytes")
    return json.loads(path.read_text(encoding="utf-8"))


def _parse_body(text: str | None) -> tuple[Any, int]:
    """Return a parsed body and its byte size, bounded to ``MAX_BODY_BYTES``."""
    if not text:
        return None, 0
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) > MAX_BODY_BYTES:
        return None, len(encoded)
    try:
        return json.loads(text), len(encoded)
    except (json.JSONDecodeError, ValueError):
        return text, len(encoded)


def _header_value(headers: Any, name: str) -> str | None:
    """Look up a header from a HAR-style ``[{"name": ..., "value": ...}]`` list."""
    if not isinstance(headers, list):
        return None
    wanted = name.casefold()
    for header in headers:
        if not isinstance(header, dict):
            continue
        key = header.get("name")
        value = header.get("value")
        if isinstance(key, str) and key.casefold() == wanted and isinstance(value, str):
            return value
    return None


def _attribute_value(raw: Any) -> Any:
    """Unwrap a single OTLP ``AnyValue``."""
    if not isinstance(raw, dict):
        return None
    for key in ("stringValue", "boolValue", "doubleValue"):
        if key in raw:
            return raw[key]
    if "intValue" in raw:
        value = raw["intValue"]
        try:
            return int(value)
        except (TypeError, ValueError):
            return None
    return None


def _attributes(span: dict[str, Any]) -> dict[str, Any]:
    attributes: dict[str, Any] = {}
    raw = span.get("attributes")
    if not isinstance(raw, list):
        return attributes
    for item in raw:
        if not isinstance(item, dict):
            continue
        key = item.get("key")
        if isinstance(key, str):
            attributes[key] = _attribute_value(item.get("value"))
    return attributes


def _first(attributes: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if attributes.get(key) is not None:
            return attributes[key]
    return None


def _span_duration_ns(span: dict[str, Any]) -> int:
    try:
        start = int(span["startTimeUnixNano"])
        end = int(span["endTimeUnixNano"])
    except (KeyError, TypeError, ValueError):
        return -1
    return end - start if end >= start else -1


def _iter_spans(document: Any) -> list[dict[str, Any]]:
    spans: list[dict[str, Any]] = []
    if not isinstance(document, dict):
        return spans
    for resource in document.get("resourceSpans", []) or []:
        if not isinstance(resource, dict):
            continue
        for scope in resource.get("scopeSpans", []) or []:
            if not isinstance(scope, dict):
                continue
            for span in scope.get("spans", []) or []:
                if isinstance(span, dict):
                    spans.append(span)
    return spans


def from_otel(document: Any) -> IngestResult:
    """Convert an OTLP/JSON trace export into shadow events."""
    result = IngestResult()
    spans = _iter_spans(document)
    if not spans:
        result.warnings.append("no spans found in OTLP document")
    for index, span in enumerate(spans):
        attributes = _attributes(span)
        method = _first(attributes, _METHOD_KEYS)
        path = _first(attributes, _PATH_KEYS)
        if not isinstance(method, str) or not isinstance(path, str):
            result.dropped += 1
            result.warnings.append(f"span {index} is missing HTTP method or path attributes")
            continue
        status = _first(attributes, _STATUS_KEYS)
        exchange = RawExchange(
            method=method,
            path=path,
            status=status if isinstance(status, int) and not isinstance(status, bool) else None,
            duration_ns=_span_duration_ns(span),
            request_content_type=_as_optional_str(attributes.get("http.request.header." "content-type")),
            response_content_type=_as_optional_str(
                attributes.get("http.response.header.content-type")
            ),
        )
        result.exchanges.append(exchange)
        result.events.append(exchange_to_event(exchange, source="otel"))
    return result


def _as_optional_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def from_har(document: Any) -> IngestResult:
    """Convert a HAR 1.2 capture into shadow events and in-memory exchanges."""
    result = IngestResult()
    log = document.get("log") if isinstance(document, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list) or not entries:
        result.warnings.append("no entries found in HAR document")
        return result
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            result.dropped += 1
            result.warnings.append(f"entry {index} is not an object")
            continue
        request = entry.get("request")
        response = entry.get("response")
        if not isinstance(request, dict) or not isinstance(response, dict):
            result.dropped += 1
            result.warnings.append(f"entry {index} is missing a request or response")
            continue
        method = request.get("method")
        url = request.get("url")
        if not isinstance(method, str) or not isinstance(url, str):
            result.dropped += 1
            result.warnings.append(f"entry {index} is missing a method or url")
            continue
        post_data = request.get("postData")
        request_text = post_data.get("text") if isinstance(post_data, dict) else None
        content = response.get("content")
        response_text = content.get("text") if isinstance(content, dict) else None
        request_body, request_bytes = _parse_body(
            request_text if isinstance(request_text, str) else None
        )
        response_body, response_bytes = _parse_body(
            response_text if isinstance(response_text, str) else None
        )
        status = response.get("status")
        time_ms = entry.get("time")
        duration_ns = (
            int(time_ms * 1_000_000)
            if isinstance(time_ms, int | float) and not isinstance(time_ms, bool) and time_ms >= 0
            else -1
        )
        exchange = RawExchange(
            method=method,
            path=url,
            status=status if isinstance(status, int) and not isinstance(status, bool) else None,
            duration_ns=duration_ns,
            request_body=request_body,
            response_body=response_body,
            request_content_type=_header_value(request.get("headers"), "content-type"),
            response_content_type=_header_value(response.get("headers"), "content-type"),
            request_bytes=request_bytes,
            response_bytes=response_bytes,
        )
        result.exchanges.append(exchange)
        result.events.append(exchange_to_event(exchange, source="har"))
    return result


def ingest_file(path: Path, kind: str) -> IngestResult:
    """Ingest an OTLP or HAR file from disk."""
    document = load_json(path)
    if kind == "otel":
        return from_otel(document)
    if kind == "har":
        return from_har(document)
    raise ValueError(f"unsupported ingest kind: {kind}")
