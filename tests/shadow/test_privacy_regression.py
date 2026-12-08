from __future__ import annotations

from pathlib import Path

import pytest

from oxidelift import cli
from oxidelift.shadow.adapters import MAX_BODY_BYTES, from_har, ingest_file
from oxidelift.shadow.canary import write_canary_plan
from oxidelift.shadow.event import RawExchange, exchange_to_event, normalize_route
from oxidelift.shadow.receipt import write_replay_receipt
from oxidelift.shadow.replay import Discrepancy, DiscrepancyCluster, ReplayResult
from oxidelift.signing import create_private_key, public_key_info
from oxidelift.util import canonical_json

ROOT = Path(__file__).parents[2]
HAR_FIXTURE = ROOT / "examples/shadow/privacy-corpus.har"
OTEL_FIXTURE = ROOT / "examples/shadow/privacy-corpus.otel.json"
MARKERS = (
    "FAKE_SECRET_DO_NOT_USE",
    "FAKE_EMAIL_DO_NOT_USE",
    "FAKE_PHONE_DO_NOT_USE",
    "FAKE_NAME_DO_NOT_USE",
    "FAKE_RESPONSE_DO_NOT_USE",
    "FAKE_BINARY_DO_NOT_USE",
)


def _assert_markers_absent(*values: str) -> None:
    for value in values:
        for marker in MARKERS:
            assert marker not in value


def test_har_fixture_drops_malformed_entries_and_persists_only_events() -> None:
    result = ingest_file(HAR_FIXTURE, "har")
    assert len(result.events) == 3
    assert result.dropped == 2
    assert {event.route for event in result.events} == {
        "/v1/users/{int}",
        "/v1/orders/{uuid}",
        "/v2/orders/{int}",
    }
    assert result.events[0].request_size_bucket.startswith("<=")
    assert result.events[0].duration_bucket == "<=16384us"
    _assert_markers_absent(canonical_json(result.to_dict()))


def test_otel_fixture_drops_malformed_spans_and_normalizes_routes() -> None:
    result = ingest_file(OTEL_FIXTURE, "otel")
    assert len(result.events) == 2
    assert result.dropped == 2
    assert {event.route for event in result.events} == {
        "/v1/customers/{int}",
        "/v2/orders/{hex}",
    }
    assert result.events[0].duration_bucket == "<=2048us"
    assert all(event.request_fingerprint.startswith("sha256:") for event in result.events)
    _assert_markers_absent(canonical_json(result.to_dict()))


def test_har_large_body_boundary_is_bucketed_without_body_persistence() -> None:
    exact_body = "x" * MAX_BODY_BYTES
    oversized_body = "FAKE_SECRET_DO_NOT_USE_" + "x" * MAX_BODY_BYTES
    document = {
        "log": {
            "entries": [
                {
                    "time": 1,
                    "request": {
                        "method": "POST",
                        "url": "/v1/upload/42",
                        "postData": {"text": exact_body},
                    },
                    "response": {"status": 200, "content": {"text": oversized_body}},
                }
            ]
        }
    }
    result = from_har(document)
    assert result.dropped == 0
    assert result.exchanges[0].request_bytes == MAX_BODY_BYTES
    assert result.exchanges[0].response_bytes == len(oversized_body)
    assert result.exchanges[0].response_body is None
    _assert_markers_absent(canonical_json(result.to_dict()), repr(result.exchanges[0]))


@pytest.mark.parametrize(("fixture", "kind"), [(HAR_FIXTURE, "har"), (OTEL_FIXTURE, "otel")])
def test_cli_event_files_and_output_do_not_contain_fixture_markers(
    fixture: Path,
    kind: str,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    output = tmp_path / "events.jsonl"
    assert (
        cli.main(["shadow", "ingest", str(fixture), "--kind", kind, "--output", str(output)])
        == 0
    )
    stdout = capsys.readouterr().out
    events = output.read_text(encoding="utf-8")
    _assert_markers_absent(stdout, events, caplog.text)


def test_receipt_canary_and_discrepancy_outputs_are_value_free(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    discrepancy = Discrepancy(
        case_index=0,
        request_fingerprint="sha256:" + "a" * 64,
        reference_shape={"t": "object", "fields": {"total": {"t": "int"}}},
        candidate_shape={"t": "object", "fields": {"total": {"t": "string"}}},
        mismatch_class="response-type",
        cluster_id="cluster:" + "b" * 32,
    )
    replay_result = ReplayResult(
        cases=1,
        passed=0,
        parity_pct=0.0,
        sandbox={
            "requested": "disabled",
            "effective": "disabled",
            "backend": "none",
            "network_isolated": False,
            "warning": "test fixture",
        },
        discrepancies=(discrepancy,),
        clusters=(
            DiscrepancyCluster(
                cluster_id=discrepancy.cluster_id,
                mismatch_class=discrepancy.mismatch_class,
                count=1,
                first_case_index=0,
                request_fingerprints=(discrepancy.request_fingerprint,),
            ),
        ),
        input_sha256="sha256:" + "c" * 64,
    )
    discrepancy_json = canonical_json(replay_result.to_dict())
    _assert_markers_absent(discrepancy_json)

    key_path = tmp_path / "signing-key.pem"
    create_private_key(key_path)
    receipt = tmp_path / "receipt.json"
    write_replay_receipt(
        receipt,
        key_path,
        payload={
            "cases": 1,
            "passed": 1,
            "parity_pct": 100.0,
            "input_sha256": "sha256:" + "d" * 64,
            "sandbox": {
                "requested": "required",
                "effective": "isolated",
                "backend": "test-fixture",
                "network_isolated": True,
                "warning": None,
            },
        },
        reference_source=ROOT / "examples/shadow/reference_handler.py",
        reference_symbol="handle",
        candidate_source=ROOT / "examples/shadow/candidate_handler.py",
        candidate_symbol="handle",
    )
    plan = tmp_path / "plan.json"
    write_canary_plan(
        plan,
        key_path,
        target="fixture_target",
        receipt_sha256="sha256:" + "e" * 64,
        trusted_receipt_key_id=public_key_info(key_path)["key_id"],
    )
    _assert_markers_absent(
        receipt.read_text(encoding="utf-8"),
        plan.read_text(encoding="utf-8"),
        capsys.readouterr().out,
    )


def test_route_and_in_memory_repr_do_not_expose_dynamic_or_payload_markers() -> None:
    marker = "FAKE_SECRET_DO_NOT_USE_ROUTE_TOKEN"
    route = normalize_route(f"/v1/accounts/{marker}?email=FAKE_EMAIL_DO_NOT_USE_route@example.test")
    assert marker not in route
    exchange = RawExchange(method="POST", path=route, request_body={"name": MARKERS[3]})
    event = exchange_to_event(exchange, source="har")
    _assert_markers_absent(repr(exchange), canonical_json(event.to_dict()))
