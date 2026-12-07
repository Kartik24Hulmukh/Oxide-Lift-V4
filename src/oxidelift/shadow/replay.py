"""Hermetic offline shadow replay and value-free discrepancy clustering."""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from oxidelift.errors import VerificationError
from oxidelift.sandbox import SandboxMode, decide, minimal_environment, sandboxed_command
from oxidelift.shadow.fingerprint import fingerprint, structure
from oxidelift.util import canonical_json, sha256_bytes, stable_digest


@dataclass(frozen=True, slots=True)
class ReplayCase:
    """A raw replay request that may exist only in bounded process memory."""

    request: Any


@dataclass(frozen=True, slots=True)
class Discrepancy:
    """A mismatch containing only type/shape evidence, never raw values."""

    case_index: int
    request_fingerprint: str
    reference_shape: dict[str, Any]
    candidate_shape: dict[str, Any]
    mismatch_class: str
    cluster_id: str


@dataclass(frozen=True, slots=True)
class DiscrepancyCluster:
    cluster_id: str
    mismatch_class: str
    count: int
    first_case_index: int
    request_fingerprints: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ReplayResult:
    cases: int
    passed: int
    parity_pct: float
    sandbox: dict[str, Any]
    discrepancies: tuple[Discrepancy, ...]
    clusters: tuple[DiscrepancyCluster, ...]
    input_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _run_handler(
    source: Path,
    symbol: str,
    cases: list[ReplayCase],
    *,
    sandbox_mode: SandboxMode,
    timeout_seconds: float,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    decision = decide(sandbox_mode)
    command = [
        sys.executable,
        "-I",
        str(Path(__file__).with_name("replay_worker.py")),
        str(source.resolve()),
        symbol,
    ]
    payload = "".join(canonical_json({"request": case.request}) + "\n" for case in cases)
    with sandboxed_command(command, source.resolve().parent, decision) as (wrapped, cwd):
        try:
            completed = subprocess.run(
                wrapped,
                cwd=cwd,
                input=payload,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
                check=False,
                env=minimal_environment(),
            )
        except subprocess.TimeoutExpired as exc:
            raise VerificationError("shadow replay worker timed out", symbol=symbol) from exc
    if completed.returncode != 0:
        raise VerificationError(
            "shadow replay worker failed",
            symbol=symbol,
            returncode=completed.returncode,
            stderr=completed.stderr[-8000:],
        )
    if len(completed.stdout.encode("utf-8")) > 64 * 1024 * 1024:
        raise VerificationError("shadow replay output exceeded 64 MiB")
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    if len(lines) != len(cases):
        raise VerificationError(
            "shadow replay returned the wrong result count",
            expected=len(cases),
            actual=len(lines),
        )
    results: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise VerificationError("shadow replay returned invalid JSON", index=index) from exc
        if not isinstance(value, dict) or not isinstance(value.get("ok"), bool):
            raise VerificationError("shadow replay violates the result protocol", index=index)
        results.append(value)
    return results, asdict(decision)


def _comparable(result: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in result.items() if key != "elapsed_ns"}


def _mismatch_class(reference: dict[str, Any], candidate: dict[str, Any]) -> str:
    if reference.get("ok") is not candidate.get("ok"):
        return "outcome-kind"
    if reference.get("ok") is False:
        expected = reference.get("exception")
        actual = candidate.get("exception")
        if isinstance(expected, dict) and isinstance(actual, dict):
            if expected.get("type") != actual.get("type"):
                return "exception-type"
            return "exception-message"
        return "exception-shape"
    if type(reference.get("value")) is not type(candidate.get("value")):
        return "response-type"
    return "response-value"


def _discrepancy(
    index: int,
    case: ReplayCase,
    reference: dict[str, Any],
    candidate: dict[str, Any],
) -> Discrepancy:
    expected = _comparable(reference)
    actual = _comparable(candidate)
    mismatch = _mismatch_class(expected, actual)
    request_digest = fingerprint(case.request)
    expected_shape = structure(expected)
    actual_shape = structure(actual)
    cluster_id = stable_digest(
        (mismatch, canonical_json(expected_shape), canonical_json(actual_shape))
    )
    return Discrepancy(
        case_index=index,
        request_fingerprint=request_digest,
        reference_shape=expected_shape,
        candidate_shape=actual_shape,
        mismatch_class=mismatch,
        cluster_id=f"cluster:{cluster_id[:32]}",
    )


def _clusters(discrepancies: list[Discrepancy]) -> tuple[DiscrepancyCluster, ...]:
    grouped: dict[str, list[Discrepancy]] = {}
    for discrepancy in discrepancies:
        grouped.setdefault(discrepancy.cluster_id, []).append(discrepancy)
    return tuple(
        DiscrepancyCluster(
            cluster_id=cluster_id,
            mismatch_class=members[0].mismatch_class,
            count=len(members),
            first_case_index=min(member.case_index for member in members),
            request_fingerprints=tuple(
                sorted({member.request_fingerprint for member in members})[:100]
            ),
        )
        for cluster_id, members in sorted(grouped.items())
    )


def replay(
    *,
    reference_source: Path,
    reference_symbol: str,
    candidate_source: Path,
    candidate_symbol: str,
    cases: list[ReplayCase],
    sandbox_mode: SandboxMode = "required",
    timeout_seconds: float = 120.0,
    maximum_cases: int = 1_000_000,
) -> ReplayResult:
    """Replay cases against two local handlers in the required network sandbox."""
    if not cases:
        raise VerificationError("shadow replay input set is empty")
    if len(cases) > maximum_cases or maximum_cases < 1 or maximum_cases > 1_000_000:
        raise VerificationError("shadow replay case limit is invalid", cases=len(cases))
    reference, reference_sandbox = _run_handler(
        reference_source,
        reference_symbol,
        cases,
        sandbox_mode=sandbox_mode,
        timeout_seconds=timeout_seconds,
    )
    candidate, candidate_sandbox = _run_handler(
        candidate_source,
        candidate_symbol,
        cases,
        sandbox_mode=sandbox_mode,
        timeout_seconds=timeout_seconds,
    )
    if reference_sandbox != candidate_sandbox:
        raise VerificationError("shadow replay sandbox decisions differ")
    discrepancies: list[Discrepancy] = []
    for index, (case, expected, actual) in enumerate(
        zip(cases, reference, candidate, strict=True)
    ):
        if _comparable(expected) == _comparable(actual):
            continue
        discrepancies.append(_discrepancy(index, case, expected, actual))
    passed = len(cases) - len(discrepancies)
    input_digest = sha256_bytes(
        "".join(canonical_json({"request": case.request}) + "\n" for case in cases).encode(
            "ascii"
        )
    )
    return ReplayResult(
        cases=len(cases),
        passed=passed,
        parity_pct=round(passed / len(cases) * 100.0, 6),
        sandbox=reference_sandbox,
        discrepancies=tuple(discrepancies),
        clusters=_clusters(discrepancies),
        input_sha256="sha256:" + input_digest,
    )
