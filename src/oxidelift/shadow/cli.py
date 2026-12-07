"""Phase 2 ``oxidelift shadow`` subcommands."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from oxidelift.errors import OxideLiftError, VerificationError
from oxidelift.receipt import verify_receipt
from oxidelift.refusal import write_refusal
from oxidelift.shadow.adapters import ingest_file
from oxidelift.shadow.canary import DEFAULT_STEPS, verify_canary_plan, write_canary_plan
from oxidelift.shadow.event import ShadowEvent
from oxidelift.shadow.fingerprint import is_bucket, is_duration_bucket
from oxidelift.shadow.replay import ReplayCase, replay
from oxidelift.shadow.spool import BoundedSpool, ResourceBudget
from oxidelift.signing import validate_key_id, write_signed
from oxidelift.util import atomic_write, canonical_json, load_jsonl, sha256_bytes, utc_now

REPLAY_SCHEMA = "https://oxidelift.dev/schemas/shadow-replay/v1"


def _path(value: str) -> Path:
    return Path(value).expanduser()


def _json_out(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def _events_to_jsonl(events: list[ShadowEvent]) -> str:
    return "".join(canonical_json(event.to_dict()) + "\n" for event in events)


def _event_is_bucketed(event: ShadowEvent) -> bool:
    return (
        is_bucket(event.request_size_bucket)
        and is_bucket(event.response_size_bucket)
        and is_duration_bucket(event.duration_bucket)
        and event.request_fingerprint.startswith("sha256:")
        and event.response_fingerprint.startswith("sha256:")
    )


def cmd_ingest(args: argparse.Namespace) -> int:
    try:
        result = ingest_file(_path(args.path), args.kind)
    except (OSError, ValueError) as exc:
        raise OxideLiftError(
            f"cannot ingest capture: {exc}", "INGEST_FAILED", exit_code=2
        ) from exc
    try:
        budget = ResourceBudget(
            max_events=args.max_events, max_event_bytes=args.max_event_bytes
        )
    except ValueError as exc:
        raise OxideLiftError(str(exc), "INVALID_BUDGET", exit_code=2) from exc
    spool = BoundedSpool(budget)
    for event in result.events:
        spool.offer(event)
    accepted = spool.drain()
    if not all(_event_is_bucketed(event) for event in accepted):
        raise OxideLiftError(
            "event contains non-bucketed data", "PRIVACY_INVARIANT", exit_code=5
        )
    if args.output:
        atomic_write(_path(args.output), _events_to_jsonl(accepted))
    summary = {
        "ok": True,
        "kind": args.kind,
        "events": len(accepted),
        "dropped_by_adapter": result.dropped,
        "spool": spool.stats().to_dict(),
        "warnings": result.warnings[:50],
        "output": str(_path(args.output)) if args.output else None,
    }
    _json_out(summary)
    return 0


def _load_cases(path: Path) -> list[ReplayCase]:
    try:
        rows = load_jsonl(path)
    except (OSError, ValueError) as exc:
        raise OxideLiftError(
            f"cannot read replay cases: {exc}", "INVALID_CASES", exit_code=2
        ) from exc
    cases: list[ReplayCase] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or "request" not in row:
            raise OxideLiftError(
                f"replay case {index} must be an object with a request field",
                "INVALID_CASES",
                exit_code=2,
            )
        cases.append(ReplayCase(request=row["request"]))
    return cases


def _replay_document(payload: dict[str, Any], args: argparse.Namespace) -> dict[str, Any]:
    return {
        "$schema": REPLAY_SCHEMA,
        "created_at": utc_now(),
        "disposition": "verified",
        "reference": {"symbol": args.reference_symbol},
        "candidate": {"symbol": args.candidate_symbol},
        "thresholds": {"minimum_parity_pct": 100.0},
        "replay": {
            "cases": payload["cases"],
            "passed": payload["passed"],
            "parity_pct": payload["parity_pct"],
            "input_sha256": payload["input_sha256"],
            "sandbox": payload["sandbox"],
        },
    }


def _refuse(args: argparse.Namespace, code: str, message: str, details: dict[str, Any]) -> None:
    refusal_out = getattr(args, "refusal_out", None)
    signing_key = getattr(args, "signing_key", None)
    if refusal_out and signing_key:
        write_refusal(
            _path(refusal_out),
            _path(signing_key),
            reason_code=code,
            message=message,
            target=getattr(args, "candidate_symbol", None),
            evidence=details,
            requirements={"phase": 2, "minimum_parity_pct": 100.0},
        )


def cmd_replay(args: argparse.Namespace) -> int:
    if (args.receipt_out is None) != (args.signing_key is None):
        raise OxideLiftError(
            "--receipt-out and --signing-key must be provided together",
            "RECEIPT_ARGUMENTS_REQUIRED",
            exit_code=2,
        )
    cases = _load_cases(_path(args.cases))
    try:
        result = replay(
            reference_source=_path(args.reference_source),
            reference_symbol=args.reference_symbol,
            candidate_source=_path(args.candidate_source),
            candidate_symbol=args.candidate_symbol,
            cases=cases,
            sandbox_mode=args.sandbox,
            timeout_seconds=args.timeout,
        )
    except OxideLiftError as exc:
        _refuse(args, exc.code, exc.message, exc.details)
        raise
    payload = result.to_dict()
    sandbox = payload["sandbox"]
    isolated = (
        sandbox.get("network_isolated") is True and sandbox.get("effective") == "isolated"
    )
    if result.parity_pct < 100.0:
        error = VerificationError(
            "shadow replay parity is below 100%",
            parity_pct=result.parity_pct,
            clusters=[asdict(cluster) for cluster in result.clusters[:20]],
        )
        _refuse(args, error.code, error.message, error.details)
        _json_out({"ok": False, **payload})
        return 5
    if args.receipt_out and not isolated:
        isolation_error = OxideLiftError(
            "signed shadow replay receipts require effective network isolation",
            "ISOLATION_REQUIRED",
            dict(sandbox),
            5,
        )
        _refuse(
            args,
            isolation_error.code,
            isolation_error.message,
            isolation_error.details,
        )
        raise isolation_error
    if args.receipt_out and args.signing_key:
        document = write_signed(
            _path(args.receipt_out), _replay_document(payload, args), _path(args.signing_key)
        )
        _json_out(document)
    else:
        _json_out({"ok": True, **payload})
    return 0


def _read_object(path: Path, what: str) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise OxideLiftError(
            f"cannot read {what}: {exc}", "INVALID_DOCUMENT", exit_code=2
        ) from exc
    if not isinstance(document, dict):
        raise OxideLiftError(f"{what} must be a JSON object", "INVALID_DOCUMENT", exit_code=2)
    return document


def _parse_steps(value: str | None) -> tuple[int, ...]:
    if not value:
        return DEFAULT_STEPS
    try:
        return tuple(int(part.strip()) for part in value.split(",") if part.strip())
    except ValueError as exc:
        raise OxideLiftError(
            "canary steps must be comma-separated integers", "INVALID_CANARY_PLAN", exit_code=2
        ) from exc


def cmd_canary_plan(args: argparse.Namespace) -> int:
    receipt_path = _path(args.receipt)
    document = _read_object(receipt_path, "receipt")
    try:
        trusted = validate_key_id(args.trusted_key_id)
    except ValueError as exc:
        raise OxideLiftError(str(exc), "TRUSTED_KEYS_ERROR", exit_code=2) from exc
    ok, message = verify_receipt(document, {trusted})
    if not ok:
        raise OxideLiftError(
            f"receipt is not trusted: {message}", "RECEIPT_NOT_TRUSTED", exit_code=5
        )
    receipt_digest = "sha256:" + sha256_bytes(receipt_path.read_bytes())
    try:
        plan = write_canary_plan(
            _path(args.output),
            _path(args.signing_key),
            target=str(document["target"]),
            receipt_sha256=receipt_digest,
            trusted_receipt_key_id=trusted,
            steps=_parse_steps(args.steps),
        )
    except ValueError as exc:
        raise OxideLiftError(str(exc), "INVALID_CANARY_PLAN", exit_code=2) from exc
    _json_out(plan)
    return 0


def cmd_canary_verify(args: argparse.Namespace) -> int:
    document = _read_object(_path(args.path), "plan")
    trusted: set[str] | None = None
    if args.trusted_key_id:
        try:
            trusted = {validate_key_id(key) for key in args.trusted_key_id}
        except ValueError as exc:
            raise OxideLiftError(str(exc), "TRUSTED_KEYS_ERROR", exit_code=2) from exc
    ok, message = verify_canary_plan(document, trusted)
    _json_out({"ok": ok, "message": message, "automatic_execution": False})
    return 0 if ok else 1


def register(subparsers: Any) -> None:
    shadow = subparsers.add_parser("shadow", help="Phase 2 shadow-traffic operations")
    shadow_sub = shadow.add_subparsers(dest="shadow_command", required=True)

    ingest = shadow_sub.add_parser("ingest", help="convert an OTLP or HAR capture to events")
    ingest.add_argument("path")
    ingest.add_argument("--kind", choices=("otel", "har"), required=True)
    ingest.add_argument("--output")
    ingest.add_argument("--max-events", type=int, default=1000)
    ingest.add_argument("--max-event-bytes", type=int, default=1024 * 1024)
    ingest.set_defaults(func=cmd_ingest)

    replay_cmd = shadow_sub.add_parser("replay", help="replay cases against two handlers")
    replay_cmd.add_argument("--reference-source", required=True)
    replay_cmd.add_argument("--reference-symbol", required=True)
    replay_cmd.add_argument("--candidate-source", required=True)
    replay_cmd.add_argument("--candidate-symbol", required=True)
    replay_cmd.add_argument("--cases", required=True)
    replay_cmd.add_argument(
        "--sandbox", choices=("required", "auto", "disabled"), default="required"
    )
    replay_cmd.add_argument("--timeout", type=float, default=120.0)
    replay_cmd.add_argument("--receipt-out")
    replay_cmd.add_argument("--refusal-out")
    replay_cmd.add_argument("--signing-key")
    replay_cmd.set_defaults(func=cmd_replay)

    canary = shadow_sub.add_parser("canary", help="inert canary plan operations")
    canary_sub = canary.add_subparsers(dest="canary_command", required=True)
    plan = canary_sub.add_parser("plan", help="write a signed, inert canary plan")
    plan.add_argument("--receipt", required=True)
    plan.add_argument("--trusted-key-id", required=True)
    plan.add_argument("--signing-key", required=True)
    plan.add_argument("--output", required=True)
    plan.add_argument("--steps")
    plan.set_defaults(func=cmd_canary_plan)
    verify_cmd = canary_sub.add_parser("verify", help="verify a canary plan")
    verify_cmd.add_argument("path")
    verify_cmd.add_argument("--trusted-key-id", action="append", default=[])
    verify_cmd.set_defaults(func=cmd_canary_verify)
