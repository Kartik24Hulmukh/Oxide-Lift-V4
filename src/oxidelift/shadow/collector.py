"""Fail-open metadata-only boundary for the optional Linux eBPF collector."""

from __future__ import annotations

import json
import math
import platform
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from oxidelift.shadow.event import RawExchange, ShadowEvent, exchange_to_event
from oxidelift.shadow.spool import BoundedSpool, ResourceBudget
from oxidelift.signing import verify_document, write_signed
from oxidelift.util import atomic_write, canonical_json, sha256_file, utc_now

EVENT_SCHEMA = "https://oxidelift.dev/schemas/ebpf-event/v1"
EVIDENCE_SCHEMA = "https://oxidelift.dev/schemas/ebpf-collector-evidence/v1"
FIXTURE_CAPTURED_AT = "1970-01-01T00:00:00Z"
MAX_EVENTS = 1_000
MAX_EVENT_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_RSS_BYTES = 256 * 1024 * 1024
MAX_OVERHEAD_PCT = 2.0
MAX_BPF_OBJECT_BYTES = 16 * 1024 * 1024
MAX_CONTROLLER_BINARY_BYTES = 128 * 1024 * 1024
_CORRELATION_ID = re.compile(r"[0-9a-f]{32}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_KERNEL_RELEASE = re.compile(r"[A-Za-z0-9._+-]{1,128}")
_EVENT_FIELDS = {
    "schema",
    "monotonic_ns",
    "pid",
    "tid",
    "cgroup_id",
    "address_family",
    "transport",
    "local_port",
    "remote_port",
    "byte_count",
    "direction",
    "correlation_id",
}
_EVIDENCE_FIELDS = {
    "$schema",
    "created_at",
    "disposition",
    "reason_code",
    "checks",
    "kernel",
    "limits",
    "object_sha256",
    "binary_sha256",
    "measured_overhead_pct",
    "signature",
}
_REASON_CODES = {
    "collector_binary_unverified",
    "collector_runtime_refused",
    "disabled_by_default",
    "environment_capabilities_available",
    "insufficient_privilege",
    "missing_btf",
    "no_audited_attach_backend",
    "object_verification_failed",
    "resource_policy_refused",
    "unsupported_os",
}
_CHECK_FIELDS = {"linux", "privileged", "btf", "resources", "object", "binary"}
_LIMIT_FIELDS = {
    "max_events",
    "max_event_bytes",
    "max_total_bytes",
    "max_rss_bytes",
    "max_overhead_pct",
    "looser_limits_opt_in",
}
_MAX_OPT_IN = {
    "max_events": 100_000,
    "max_event_bytes": 16 * 1024 * 1024,
    "max_total_bytes": 2 * 1024 * 1024 * 1024,
    "max_rss_bytes": 2 * 1024 * 1024 * 1024,
    "max_overhead_pct": 10.0,
}


@dataclass(frozen=True, slots=True)
class CollectorLimits:
    max_events: int = MAX_EVENTS
    max_event_bytes: int = MAX_EVENT_BYTES
    max_total_bytes: int = MAX_TOTAL_BYTES
    max_rss_bytes: int = MAX_RSS_BYTES
    max_overhead_pct: float = MAX_OVERHEAD_PCT
    allow_looser_limits: bool = False

    def __post_init__(self) -> None:
        values = (
            self.max_events,
            self.max_event_bytes,
            self.max_total_bytes,
            self.max_rss_bytes,
        )
        if any(
            isinstance(value, bool) or not isinstance(value, int) or value < 1
            for value in values
        ):
            raise ValueError("collector resource limits must be positive integers")
        overhead_ceiling = (
            _MAX_OPT_IN["max_overhead_pct"] if self.allow_looser_limits else MAX_OVERHEAD_PCT
        )
        if (
            isinstance(self.max_overhead_pct, bool)
            or not isinstance(self.max_overhead_pct, int | float)
            or not 0 < self.max_overhead_pct <= overhead_ceiling
        ):
            raise ValueError("collector overhead limit exceeds the allowed policy")
        if not isinstance(self.allow_looser_limits, bool):
            raise ValueError("allow_looser_limits must be boolean")
        if self.max_total_bytes < self.max_event_bytes:
            raise ValueError("max_total_bytes must be at least max_event_bytes")
        if self.max_total_bytes > self.max_rss_bytes:
            raise ValueError("max_total_bytes must not exceed max_rss_bytes")
        for name, value in (
            ("max_events", self.max_events),
            ("max_event_bytes", self.max_event_bytes),
            ("max_total_bytes", self.max_total_bytes),
            ("max_rss_bytes", self.max_rss_bytes),
            ("max_overhead_pct", float(self.max_overhead_pct)),
        ):
            hard_limit = {
                "max_events": MAX_EVENTS,
                "max_event_bytes": MAX_EVENT_BYTES,
                "max_total_bytes": MAX_TOTAL_BYTES,
                "max_rss_bytes": MAX_RSS_BYTES,
                "max_overhead_pct": MAX_OVERHEAD_PCT,
            }[name]
            if value > hard_limit and (
                not self.allow_looser_limits or value > _MAX_OPT_IN[name]
            ):
                raise ValueError(f"{name} exceeds policy; explicit bounded opt-in is required")

    def to_dict(self) -> dict[str, int | float | bool]:
        return {
            "max_events": self.max_events,
            "max_event_bytes": self.max_event_bytes,
            "max_total_bytes": self.max_total_bytes,
            "max_rss_bytes": self.max_rss_bytes,
            "max_overhead_pct": float(self.max_overhead_pct),
            "looser_limits_opt_in": self.allow_looser_limits,
        }


def validate_collector_event(value: object, *, maximum_bytes: int = MAX_EVENT_BYTES) -> bool:
    """Validate the exact v1 metadata ABI without retaining unknown fields."""
    if not isinstance(value, dict) or set(value) != _EVENT_FIELDS:
        return False
    try:
        if len(canonical_json(value).encode("ascii")) > maximum_bytes:
            return False
    except (TypeError, ValueError, UnicodeError):
        return False
    if value.get("schema") != EVENT_SCHEMA:
        return False
    for field in ("monotonic_ns", "byte_count"):
        number = value.get(field)
        if isinstance(number, bool) or not isinstance(number, int) or not 0 <= number <= 2**64 - 1:
            return False
    for field in ("pid", "tid"):
        number = value.get(field)
        if isinstance(number, bool) or not isinstance(number, int) or not 0 <= number <= 2**32 - 1:
            return False
    cgroup_id = value.get("cgroup_id")
    if cgroup_id is not None and (
        isinstance(cgroup_id, bool)
        or not isinstance(cgroup_id, int)
        or not 0 <= cgroup_id <= 2**64 - 1
    ):
        return False
    for field in ("local_port", "remote_port"):
        number = value.get(field)
        if isinstance(number, bool) or not isinstance(number, int) or not 0 <= number <= 65_535:
            return False
    if not isinstance(value.get("address_family"), str) or value["address_family"] not in {
        "ipv4",
        "ipv6",
    }:
        return False
    if not isinstance(value.get("transport"), str) or value["transport"] not in {"tcp", "udp"}:
        return False
    if not isinstance(value.get("direction"), str) or value["direction"] not in {
        "ingress",
        "egress",
    }:
        return False
    correlation_id = value.get("correlation_id")
    return isinstance(correlation_id, str) and _CORRELATION_ID.fullmatch(correlation_id) is not None


def collector_event_to_shadow(
    value: object, *, captured_at: str | None = None, maximum_bytes: int = MAX_EVENT_BYTES
) -> ShadowEvent:
    """Convert validated packet metadata to the existing value-free event model."""
    if not validate_collector_event(value, maximum_bytes=maximum_bytes):
        raise ValueError("collector event failed the strict v1 schema")
    if captured_at is not None and _TIMESTAMP.fullmatch(captured_at) is None:
        raise ValueError("captured_at must be a UTC timestamp")
    assert isinstance(value, dict)
    incoming = value["direction"] == "ingress"
    exchange = RawExchange(
        method="UNKNOWN",
        path="/{opaque}",
        status=None,
        duration_ns=-1,
        request_bytes=value["byte_count"] if incoming else 0,
        response_bytes=0 if incoming else value["byte_count"],
    )
    return exchange_to_event(
        exchange,
        source="ebpf",
        captured_at=captured_at or utc_now(),
    )


def overhead_within_budget(measured_pct: float, limits: CollectorLimits) -> bool:
    return (
        isinstance(measured_pct, int | float)
        and not isinstance(measured_pct, bool)
        and 0 <= measured_pct <= limits.max_overhead_pct
    )


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate collector event key")
        result[key] = value
    return result


def _is_linux() -> bool:
    """Report the running platform at call time without static folding."""
    return str(sys.platform).startswith("linux")


def _kernel_release() -> str | None:
    """Return the host kernel release only when it fits the evidence schema.

    The value is untrusted host metadata. Anything that does not match the
    strict evidence pattern (empty, spaced, control characters, oversized) is
    omitted rather than copied into signed evidence.
    """
    try:
        release = platform.release()
    except Exception:
        return None
    if not isinstance(release, str) or _KERNEL_RELEASE.fullmatch(release) is None:
        return None
    return release


def _proc_status_lines() -> list[str]:
    try:
        return Path("/proc/self/status").read_text(encoding="ascii").splitlines()
    except OSError:
        return []


def _is_privileged() -> bool:
    if not _is_linux():
        return False
    lines = _proc_status_lines()
    try:
        for line in lines:
            if line.startswith("Uid:"):
                ids = line.partition(":")[2].split()
                if len(ids) >= 2 and int(ids[1]) == 0:
                    return True
        for line in lines:
            if line.startswith("CapEff:"):
                capabilities = int(line.partition(":")[2].strip(), 16)
                return bool(capabilities & (1 << 39) or capabilities & (1 << 21))
    except (ValueError, IndexError):
        return False
    return False


def _current_rss_bytes() -> int | None:
    try:
        for line in _proc_status_lines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except (ValueError, IndexError):
        return None
    return None


def capability_report(
    limits: CollectorLimits | None = None,
    *,
    btf_path: Path = Path("/sys/kernel/btf/vmlinux"),
) -> dict[str, Any]:
    """Read capabilities only; this function never loads or attaches a program."""
    policy = limits or CollectorLimits()
    linux = _is_linux()
    privileged = _is_privileged() if linux else False
    btf = linux and btf_path.is_file()
    rss = _current_rss_bytes() if linux else None
    resources = rss is not None and rss <= policy.max_rss_bytes
    return {
        "linux": linux,
        "kernel": _kernel_release() if linux else None,
        "privileged": privileged,
        "btf": btf,
        "btf_path": str(btf_path) if linux else None,
        "resources": resources,
        "current_rss_bytes": rss,
        "limits": policy.to_dict(),
    }


def _evidence(
    *,
    disposition: str,
    reason_code: str,
    checks: dict[str, bool],
    limits: CollectorLimits,
    kernel: str | None,
    object_sha256: str | None = None,
    binary_sha256: str | None = None,
    measured_overhead_pct: float | None = None,
) -> dict[str, Any]:
    return {
        "$schema": EVIDENCE_SCHEMA,
        "created_at": utc_now(),
        "disposition": disposition,
        "reason_code": reason_code,
        "checks": checks,
        "kernel": kernel,
        "limits": limits.to_dict(),
        "object_sha256": object_sha256,
        "binary_sha256": binary_sha256,
        "measured_overhead_pct": measured_overhead_pct,
    }


def validate_collector_evidence(document: object) -> tuple[bool, str]:
    if not isinstance(document, dict) or set(document) != _EVIDENCE_FIELDS:
        return False, "collector evidence fields are incomplete or unexpected"
    if document.get("$schema") != EVIDENCE_SCHEMA:
        return False, "unsupported collector evidence schema"
    if not isinstance(document.get("disposition"), str) or document["disposition"] not in {
        "capability",
        "refused",
    }:
        return False, "invalid collector evidence disposition"
    if (
        not isinstance(document.get("reason_code"), str)
        or document["reason_code"] not in _REASON_CODES
    ):
        return False, "invalid collector refusal code"
    if (
        not isinstance(document.get("created_at"), str)
        or _TIMESTAMP.fullmatch(document["created_at"]) is None
    ):
        return False, "invalid collector evidence timestamp"
    checks = document.get("checks")
    if not isinstance(checks, dict) or set(checks) != _CHECK_FIELDS or any(
        not isinstance(value, bool) for value in checks.values()
    ):
        return False, "invalid collector capability checks"
    kernel = document.get("kernel")
    if kernel is not None and (
        not isinstance(kernel, str) or _KERNEL_RELEASE.fullmatch(kernel) is None
    ):
        return False, "invalid kernel version"
    limits = document.get("limits")
    if not isinstance(limits, dict) or set(limits) != _LIMIT_FIELDS:
        return False, "invalid collector resource limits"
    try:
        CollectorLimits(
            max_events=limits["max_events"],
            max_event_bytes=limits["max_event_bytes"],
            max_total_bytes=limits["max_total_bytes"],
            max_rss_bytes=limits["max_rss_bytes"],
            max_overhead_pct=limits["max_overhead_pct"],
            allow_looser_limits=limits["looser_limits_opt_in"],
        )
    except (TypeError, ValueError):
        return False, "collector resource limits violate policy"
    object_sha256 = document.get("object_sha256")
    if object_sha256 is not None and (
        not isinstance(object_sha256, str) or _SHA256.fullmatch(object_sha256) is None
    ):
        return False, "invalid collector object digest"
    binary_sha256 = document.get("binary_sha256")
    if binary_sha256 is not None and (
        not isinstance(binary_sha256, str) or _SHA256.fullmatch(binary_sha256) is None
    ):
        return False, "invalid collector binary digest"
    overhead = document.get("measured_overhead_pct")
    if overhead is not None and (
        isinstance(overhead, bool)
        or not isinstance(overhead, int | float)
        or not math.isfinite(overhead)
        or overhead < 0
    ):
        return False, "invalid measured collector overhead"
    signature = document.get("signature")
    if not isinstance(signature, dict) or set(signature) != {
        "algorithm",
        "key_id",
        "public_key",
        "value",
    }:
        return False, "collector evidence signature is missing"
    return True, "collector evidence schema is valid"


def verify_collector_evidence(
    document: dict[str, Any], trusted_key_ids: set[str] | None = None
) -> tuple[bool, str]:
    valid, message = validate_collector_evidence(document)
    if not valid:
        return False, message
    return verify_document(document, trusted_key_ids)


def write_collector_evidence(
    path: Path,
    signing_key: Path,
    *,
    disposition: str,
    reason_code: str,
    checks: dict[str, bool],
    limits: CollectorLimits,
    kernel: str | None,
    object_sha256: str | None = None,
    binary_sha256: str | None = None,
    measured_overhead_pct: float | None = None,
) -> dict[str, Any]:
    document = _evidence(
        disposition=disposition,
        reason_code=reason_code,
        checks=checks,
        limits=limits,
        kernel=kernel,
        object_sha256=object_sha256,
        binary_sha256=binary_sha256,
        measured_overhead_pct=measured_overhead_pct,
    )
    signed = write_signed(path, document, signing_key)
    valid, message = validate_collector_evidence(signed)
    if not valid:
        raise ValueError(message)
    return signed


def _checks(report: dict[str, Any], *, object_ok: bool, binary_ok: bool) -> dict[str, bool]:
    return {
        "linux": report["linux"],
        "privileged": report["privileged"],
        "btf": report["btf"],
        "resources": report["resources"],
        "object": object_ok,
        "binary": binary_ok,
    }


def _refusal_reason(checks: dict[str, bool], *, enabled: bool) -> str | None:
    if not enabled:
        return "disabled_by_default"
    for key, reason in (
        ("linux", "unsupported_os"),
        ("privileged", "insufficient_privilege"),
        ("btf", "missing_btf"),
        ("resources", "resource_policy_refused"),
    ):
        if not checks[key]:
            return reason
    for key, reason in (
        ("object", "object_verification_failed"),
        ("binary", "collector_binary_unverified"),
    ):
        if not checks[key]:
            return reason
    return None


def doctor(
    *,
    limits: CollectorLimits | None = None,
    btf_path: Path = Path("/sys/kernel/btf/vmlinux"),
) -> tuple[dict[str, Any], str | None]:
    policy = limits or CollectorLimits()
    report = capability_report(policy, btf_path=btf_path)
    checks = _checks(report, object_ok=False, binary_ok=False)
    reason = next(
        (
            failure
            for key, failure in (
                ("linux", "unsupported_os"),
                ("privileged", "insufficient_privilege"),
                ("btf", "missing_btf"),
                ("resources", "resource_policy_refused"),
            )
            if not checks[key]
        ),
        None,
    )
    report["environment_ready"] = reason is None
    report["attach_backend_available"] = False
    report["reason_code"] = reason or "environment_capabilities_available"
    return report, reason


def run_collector(
    *,
    enabled: bool,
    object_path: Path | None,
    expected_sha256: str | None,
    binary_path: Path | None,
    expected_binary_sha256: str | None,
    evidence_path: Path,
    signing_key: Path,
    limits: CollectorLimits | None = None,
    btf_path: Path = Path("/sys/kernel/btf/vmlinux"),
    timeout_seconds: float = 30.0,
) -> tuple[int, dict[str, Any]]:
    policy = limits or CollectorLimits()
    report = capability_report(policy, btf_path=btf_path)
    object_digest: str | None = None
    object_ok = False
    if enabled and (
        object_path is not None
        and expected_sha256 is not None
        and _SHA256.fullmatch(expected_sha256)
    ):
        try:
            if object_path.is_file() and object_path.stat().st_size <= MAX_BPF_OBJECT_BYTES:
                object_digest = sha256_file(object_path)
                object_ok = object_digest == expected_sha256
        except OSError:
            object_ok = False
    binary_digest: str | None = None
    binary_ok = False
    if enabled and (
        binary_path is not None
        and expected_binary_sha256 is not None
        and _SHA256.fullmatch(expected_binary_sha256)
    ):
        try:
            if (
                binary_path.is_file()
                and binary_path.stat().st_size <= MAX_CONTROLLER_BINARY_BYTES
            ):
                binary_digest = sha256_file(binary_path)
                binary_ok = binary_digest == expected_binary_sha256
        except OSError:
            binary_ok = False
    checks = _checks(report, object_ok=object_ok, binary_ok=binary_ok)
    reason = _refusal_reason(checks, enabled=enabled)
    if reason:
        evidence = write_collector_evidence(
            evidence_path,
            signing_key,
            disposition="refused",
            reason_code=reason,
            checks=checks,
            limits=policy,
            kernel=report["kernel"],
            object_sha256=object_digest if object_ok else None,
            binary_sha256=binary_digest if binary_ok else None,
        )
        report.update({"ready": False, "reason_code": reason, "evidence": evidence})
        return 5, report

    assert object_path is not None and binary_path is not None and object_digest is not None
    try:
        command = [
            str(binary_path),
            "run",
            "--object",
            str(object_path),
            "--object-sha256",
            object_digest,
            "--max-events",
            str(policy.max_events),
            "--max-event-bytes",
            str(policy.max_event_bytes),
            "--max-total-bytes",
            str(policy.max_total_bytes),
            "--max-rss-bytes",
            str(policy.max_rss_bytes),
            "--max-overhead-pct",
            str(policy.max_overhead_pct),
        ]
        if policy.allow_looser_limits:
            command.append("--allow-looser-limits")
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={},
            timeout=timeout_seconds,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        completed = None
    success = False
    reason = (
        "no_audited_attach_backend"
        if completed is not None and completed.returncode == 0
        else "collector_runtime_refused"
    )
    evidence = write_collector_evidence(
        evidence_path,
        signing_key,
        disposition="refused",
        reason_code=reason,
        checks=checks,
        limits=policy,
        kernel=report["kernel"],
        object_sha256=object_digest,
        binary_sha256=binary_digest,
    )
    report.update({"ready": success, "reason_code": reason, "evidence": evidence})
    return (0 if success else 5), report


def ingest_fixture(
    path: Path,
    *,
    output: Path | None = None,
    limits: CollectorLimits | None = None,
) -> dict[str, Any]:
    """Ingest strict JSONL fixtures; this never opens a kernel collector."""
    policy = limits or CollectorLimits()
    spool = BoundedSpool(
        ResourceBudget(
            max_events=policy.max_events,
            max_event_bytes=policy.max_event_bytes,
            max_total_bytes=policy.max_total_bytes,
            max_overhead_pct=policy.max_overhead_pct,
        )
    )
    started = time.perf_counter_ns()
    malformed = 0
    oversized = 0
    try:
        if path.stat().st_size > 64 * 1024 * 1024:
            raise ValueError("collector fixture exceeds the 64 MiB input limit")
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                encoded_size = len(line.encode("utf-8"))
                if encoded_size > policy.max_event_bytes:
                    oversized += 1
                    continue
                try:
                    value = json.loads(line, object_pairs_hook=_unique_json_object)
                    event = collector_event_to_shadow(
                        value,
                        captured_at=FIXTURE_CAPTURED_AT,
                        maximum_bytes=policy.max_event_bytes,
                    )
                except (json.JSONDecodeError, UnicodeError, ValueError, RecursionError):
                    malformed += 1
                    continue
                spool.offer(event)
    except OSError as exc:
        raise ValueError("cannot read collector fixture") from exc
    elapsed = max(time.perf_counter_ns() - started, 1)
    spool.observe_request(elapsed)
    accepted = spool.drain()
    if output is not None:
        atomic_write(
            output,
            "".join(canonical_json(event.to_dict()) + "\n" for event in accepted),
        )
    stats = spool.stats().to_dict()
    return {
        "ok": malformed == 0 and oversized == 0 and stats["dropped"] == 0,
        "mode": "fixture",
        "kernel_attach_tested": False,
        "events": len(accepted),
        "malformed": malformed,
        "oversized": oversized,
        "spool": stats,
        "measured_work_ns": elapsed,
        "looser_limits_opt_in": policy.allow_looser_limits,
        "output": str(output) if output is not None else None,
    }
