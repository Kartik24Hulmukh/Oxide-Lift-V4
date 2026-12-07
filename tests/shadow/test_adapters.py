from __future__ import annotations

import json
from pathlib import Path

from oxidelift.shadow.adapters import from_har, from_otel, ingest_file


def _har(body: dict) -> dict:
    return {
        "log": {
            "entries": [
                {
                    "time": 12.5,
                    "request": {
                        "method": "POST",
                        "url": "https://api.test/v1/login",
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "postData": {"text": json.dumps(body)},
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "content-type", "value": "application/json"}],
                        "content": {"text": json.dumps({"token": "secret-token"})},
                    },
                }
            ]
        }
    }


def test_har_ingest_produces_value_free_events() -> None:
    result = from_har(_har({"email": "a@b.co", "password": "hunter2"}))
    assert len(result.events) == 1
    serialized = json.dumps(result.to_dict())
    assert "hunter2" not in serialized
    assert "secret-token" not in serialized
    assert result.events[0].route == "/v1/login"
    assert result.events[0].status_class == "2xx"


def test_har_drops_malformed_entries() -> None:
    document = {"log": {"entries": [{"request": {}, "response": {}}, "bad"]}}
    result = from_har(document)
    assert result.dropped == 2
    assert result.events == []


def test_otel_ingest_reads_http_attributes() -> None:
    document = {
        "resourceSpans": [
            {
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "startTimeUnixNano": "100",
                                "endTimeUnixNano": "1100",
                                "attributes": [
                                    {
                                        "key": "http.request.method",
                                        "value": {"stringValue": "GET"},
                                    },
                                    {
                                        "key": "url.path",
                                        "value": {"stringValue": "/health"},
                                    },
                                    {
                                        "key": "http.response.status_code",
                                        "value": {"intValue": "200"},
                                    },
                                ],
                            }
                        ]
                    }
                ]
            }
        ]
    }
    result = from_otel(document)
    assert len(result.events) == 1
    assert result.events[0].route == "/health"
    assert result.events[0].method == "GET"
    assert result.events[0].status_class == "2xx"


def test_ingest_file_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "capture.har"
    path.write_text(json.dumps(_har({"a": 1})), encoding="utf-8")
    result = ingest_file(path, "har")
    assert len(result.events) == 1
