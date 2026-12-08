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
from oxidelift.shadow import cow_cli
from oxidelift.shadow.adapters import ingest_file
from oxidelift.shadow.canary import DEFAULT_STEPS, verify_canary_plan, write_canary_plan
from oxidelift.shadow.collector import (
    CollectorLimits,
    ingest_fixture,
    run_collector,
    validate_collector_evidence,
    verify_collector_evidence,
    write_collector_evidence,
)
from oxidelift.shadow.collector import doctor as collector_doctor
from oxidelift.shadow.event import ShadowEvent
from oxidelift.shadow.fingerprint import is_bucket, is_duration_bucket
from oxidelift.shadow.receipt import SCHEMA as REPLAY_SCHEMA
from oxidelift.shadow.receipt import (
    validate_replay_receipt,
    verify_replay_receipt,
    verify_replay_sources,
    write_replay_receipt,
)
from oxidelift.shadow.replay import ReplayCase, replay
from oxidelift.shadow.spool import BoundedSpool, ResourceBudget
from oxidelift.signing import validate_key_id, verify_document
from oxidelift.util import atomic_write, canonical_json, load_jsonl, sha256_bytes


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
        try:
            document = write_replay_receipt(
                _path(args.receipt_out),
                _path(args.signing_key),
                payload=payload,
                reference_source=_path(args.reference_source),
                reference_symbol=args.reference_symbol,
                candidate_source=_path(args.candidate_source),
                candidate_symbol=args.candidate_symbol,
            )
        except (OSError, ValueError) as exc:
            raise OxideLiftError(
                "cannot create replay receipt from source artifacts",
                "RECEIPT_SOURCE_FAILED",
                exit_code=2,
            ) from exc
        _json_out(document)
    else:
        _json_out({"ok": True, **payload})
    return 0


def cmd_receipt_verify(args: argparse.Namespace) -> int:
    document = _read_object(_path(args.path), "receipt")
    try:
        trusted = {validate_key_id(key) for key in args.trusted_key_id}
    except ValueError as exc:
        raise OxideLiftError(str(exc), "TRUSTED_KEYS_ERROR", exit_code=2) from exc
    if args.require_trusted and not trusted:
        raise OxideLiftError(
            "--require-trusted requires at least one --trusted-key-id",
            "TRUSTED_KEYS_REQUIRED",
            exit_code=2,
        )
    signature_valid, signature_message = verify_document(document)
    schema_valid, schema_message = validate_replay_receipt(document)
    signer = document.get("signature")
    signer_key_id = signer.get("key_id") if isinstance(signer, dict) else None
    trust_valid: bool | None = None
    if trusted:
        trust_valid = (
            signature_valid and isinstance(signer_key_id, str) and signer_key_id in trusted
        )
    paths = (args.reference_source, args.candidate_source, args.cases)
    provided = tuple(path is not None for path in paths)
    if any(provided) and not all(provided):
        raise OxideLiftError(
            "source verification requires --reference-source, --candidate-source, and --cases",
            "SOURCE_ARGUMENTS_REQUIRED",
            exit_code=2,
        )
    source_valid: bool | None = None
    source_message: str | None = None
    if all(provided):
        source_valid, source_message = verify_replay_sources(
            document,
            reference_source=_path(args.reference_source),
            candidate_source=_path(args.candidate_source),
            cases=_path(args.cases),
        )
    ok = schema_valid and signature_valid and (trust_valid is not False)
    if source_valid is False:
        ok = False
    result = {
        "ok": ok,
        "schema_valid": schema_valid,
        "schema_message": schema_message,
        "signature_valid": signature_valid,
        "signature_message": signature_message,
        "trust_valid": trust_valid,
        "source_binding_valid": source_valid,
        "source_binding_message": source_message,
    }
    _json_out(result)
    return 0 if ok else 1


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
    schema = document.get("$schema")
    source_paths = (args.reference_source, args.candidate_source, args.cases)
    provided = tuple(path is not None for path in source_paths)
    if any(provided) and not all(provided):
        raise OxideLiftError(
            "source verification requires --reference-source, --candidate-source, and --cases",
            "SOURCE_ARGUMENTS_REQUIRED",
            exit_code=2,
        )
    if schema == REPLAY_SCHEMA:
        ok, message = verify_replay_receipt(document, {trusted})
        candidate = document.get("candidate")
        target = candidate.get("symbol") if isinstance(candidate, dict) else None
        if ok and all(provided):
            ok, message = verify_replay_sources(
                document,
                reference_source=_path(args.reference_source),
                candidate_source=_path(args.candidate_source),
                cases=_path(args.cases),
            )
    elif schema == "https://oxidelift.dev/schemas/verification/v1":
        ok, message = verify_receipt(document, {trusted})
        target = document.get("target")
        if any(provided):
            raise OxideLiftError(
                "source binding paths are only supported for shadow replay receipts",
                "SOURCE_ARGUMENTS_INVALID",
                exit_code=2,
            )
    else:
        raise OxideLiftError(
            "receipt schema is not supported for canary planning",
            "RECEIPT_SCHEMA_UNSUPPORTED",
            exit_code=5,
        )
    if not ok:
        raise OxideLiftError(
            f"receipt is not trusted: {message}", "RECEIPT_NOT_TRUSTED", exit_code=5
        )
    receipt_digest = "sha256:" + sha256_bytes(receipt_path.read_bytes())
    try:
        plan = write_canary_plan(
            _path(args.output),
            _path(args.signing_key),
            target=str(target),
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


def _collector_limits(args: argparse.Namespace) -> CollectorLimits:
    try:
        return CollectorLimits(
            max_events=args.max_events,
            max_event_bytes=args.max_event_bytes,
            max_total_bytes=args.max_total_bytes,
            max_rss_bytes=args.max_rss_bytes,
            max_overhead_pct=args.max_overhead_pct,
            allow_looser_limits=args.allow_looser_limits,
        )
    except ValueError as exc:
        raise OxideLiftError(str(exc), "INVALID_COLLECTOR_POLICY", exit_code=2) from exc


def _collector_evidence_args(args: argparse.Namespace) -> tuple[Path, Path]:
    if not args.evidence_out or not args.signing_key:
        raise OxideLiftError(
            "collector operations require --evidence-out and --signing-key",
            "COLLECTOR_EVIDENCE_REQUIRED",
            exit_code=2,
        )
    return _path(args.evidence_out), _path(args.signing_key)


def cmd_collector_doctor(args: argparse.Namespace) -> int:
    limits = _collector_limits(args)
    report, reason = collector_doctor(limits=limits)
    if (args.evidence_out is None) != (args.signing_key is None):
        raise OxideLiftError(
            "--evidence-out and --signing-key must be provided together",
            "COLLECTOR_EVIDENCE_REQUIRED",
            exit_code=2,
        )
    if args.evidence_out and args.signing_key:
        checks = {
            "linux": report["linux"],
            "privileged": report["privileged"],
            "btf": report["btf"],
            "resources": report["resources"],
            "object": False,
            "binary": False,
        }
        try:
            evidence = write_collector_evidence(
                _path(args.evidence_out),
                _path(args.signing_key),
                disposition="capability" if reason is None else "refused",
                reason_code=report["reason_code"],
                checks=checks,
                limits=limits,
                kernel=report["kernel"],
            )
        except (OSError, ValueError) as exc:
            raise OxideLiftError(
                "cannot write signed collector evidence", "COLLECTOR_EVIDENCE_FAILED", exit_code=2
            ) from exc
        report["evidence"] = evidence
    _json_out(report)
    return 0 if reason is None else 1


def cmd_collector_run(args: argparse.Namespace) -> int:
    limits = _collector_limits(args)
    evidence_out, signing_key = _collector_evidence_args(args)
    try:
        code, report = run_collector(
            enabled=args.enable,
            object_path=_path(args.object) if args.object else None,
            expected_sha256=args.object_sha256,
            binary_path=_path(args.binary) if args.binary else None,
            expected_binary_sha256=args.binary_sha256,
            evidence_path=evidence_out,
            signing_key=signing_key,
            limits=limits,
        )
    except (OSError, ValueError) as exc:
        raise OxideLiftError(
            "collector preflight or evidence signing failed",
            "COLLECTOR_PREFLIGHT_FAILED",
            exit_code=5,
        ) from exc
    _json_out(report)
    return code


def cmd_collector_ingest_fixture(args: argparse.Namespace) -> int:
    limits = _collector_limits(args)
    try:
        report = ingest_fixture(
            _path(args.path),
            output=_path(args.output) if args.output else None,
            limits=limits,
        )
    except (OSError, ValueError) as exc:
        raise OxideLiftError(
            "cannot ingest collector fixture", "COLLECTOR_FIXTURE_FAILED", exit_code=2
        ) from exc
    _json_out(report)
    return 0 if report["ok"] else 1


def cmd_collector_verify_evidence(args: argparse.Namespace) -> int:
    document = _read_object(_path(args.path), "collector evidence")
    try:
        trusted = {validate_key_id(key) for key in args.trusted_key_id}
    except ValueError as exc:
        raise OxideLiftError(str(exc), "TRUSTED_KEYS_ERROR", exit_code=2) from exc
    if not trusted:
        raise OxideLiftError(
            "collector evidence verification requires --trusted-key-id",
            "TRUSTED_KEYS_REQUIRED",
            exit_code=2,
        )
    schema_valid, schema_message = validate_collector_evidence(document)
    signature_valid, signature_message = verify_collector_evidence(document, trusted)
    ok = schema_valid and signature_valid
    _json_out(
        {
            "ok": ok,
            "schema_valid": schema_valid,
            "schema_message": schema_message,
            "signature_valid": signature_valid,
            "signature_message": signature_message,
        }
    )
    return 0 if ok else 1


def _add_collector_limit_arguments(command: argparse.ArgumentParser) -> None:
    command.add_argument("--max-events", type=int, default=1000)
    command.add_argument("--max-event-bytes", type=int, default=1024 * 1024)
    command.add_argument("--max-total-bytes", type=int, default=256 * 1024 * 1024)
    command.add_argument("--max-rss-bytes", type=int, default=256 * 1024 * 1024)
    command.add_argument("--max-overhead-pct", type=float, default=2.0)
    command.add_argument("--allow-looser-limits", action="store_true")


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
    plan.add_argument("--reference-source")
    plan.add_argument("--candidate-source")
    plan.add_argument("--cases")
    plan.set_defaults(func=cmd_canary_plan)

    receipt = shadow_sub.add_parser("receipt", help="replay receipt operations")
    receipt_sub = receipt.add_subparsers(dest="receipt_command", required=True)
    receipt_verify = receipt_sub.add_parser("verify", help="verify a shadow replay receipt")
    receipt_verify.add_argument("path")
    receipt_verify.add_argument("--trusted-key-id", action="append", default=[])
    receipt_verify.add_argument("--require-trusted", action="store_true")
    receipt_verify.add_argument("--reference-source")
    receipt_verify.add_argument("--candidate-source")
    receipt_verify.add_argument("--cases")
    receipt_verify.set_defaults(func=cmd_receipt_verify)

    verify_cmd = canary_sub.add_parser("verify", help="verify a canary plan")
    verify_cmd.add_argument("path")
    verify_cmd.add_argument("--trusted-key-id", action="append", default=[])
    verify_cmd.set_defaults(func=cmd_canary_verify)

    collector = shadow_sub.add_parser(
        "collector", help="metadata-only Linux eBPF collector operations"
    )
    collector_sub = collector.add_subparsers(dest="collector_command", required=True)
    collector_doctor_cmd = collector_sub.add_parser(
        "doctor", help="read-only Linux, BTF, privilege, and resource capability check"
    )
    _add_collector_limit_arguments(collector_doctor_cmd)
    collector_doctor_cmd.add_argument("--evidence-out")
    collector_doctor_cmd.add_argument("--signing-key")
    collector_doctor_cmd.set_defaults(func=cmd_collector_doctor)

    collector_run_cmd = collector_sub.add_parser(
        "run", help="run the separate collector only after explicit enablement and preflight"
    )
    collector_run_cmd.add_argument("--enable", action="store_true")
    collector_run_cmd.add_argument("--binary")
    collector_run_cmd.add_argument("--binary-sha256")
    collector_run_cmd.add_argument("--object")
    collector_run_cmd.add_argument("--object-sha256")
    collector_run_cmd.add_argument("--evidence-out", required=True)
    collector_run_cmd.add_argument("--signing-key", required=True)
    _add_collector_limit_arguments(collector_run_cmd)
    collector_run_cmd.set_defaults(func=cmd_collector_run)

    fixture = collector_sub.add_parser(
        "ingest-fixture", help="deterministically convert metadata JSONL without kernel access"
    )
    fixture.add_argument("path")
    fixture.add_argument("--output")
    _add_collector_limit_arguments(fixture)
    fixture.set_defaults(func=cmd_collector_ingest_fixture)

    evidence = collector_sub.add_parser(
        "verify-evidence", help="verify signed collector evidence against a trusted key"
    )
    evidence.add_argument("path")
    evidence.add_argument("--trusted-key-id", action="append", default=[])
    evidence.set_defaults(func=cmd_collector_verify_evidence)

    cow_cli.register(shadow_sub)
