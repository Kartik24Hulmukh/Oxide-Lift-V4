from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from oxidelift.profile import ProfileData, load_profile, match_sample
from oxidelift.source import SourceSymbol, discover_symbols


@dataclass(frozen=True, slots=True)
class XrayFinding:
    rank: int
    symbol: str
    path: str
    line: int
    runtime: str
    cpu_pct: float
    milliseconds_per_call: float
    estimated_ffi_ms: float
    suitability: str
    estimated_monthly_savings_usd: float | None
    hazards: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def estimate_ffi_ms(symbol: SourceSymbol) -> float:
    # Conservative fixed crossing cost plus relative payload conversion weight.
    return round(0.035 + symbol.ffi_payload_weight * 0.018, 4)


def _finding(
    symbol: SourceSymbol,
    profile: ProfileData | None,
    monthly_compute_usd: float | None,
) -> tuple[float, XrayFinding]:
    sample = match_sample(symbol.qualified_name, profile.samples) if profile else None
    self_seconds = sample.self_seconds if sample else 0.0
    cpu_pct = (
        self_seconds / profile.total_seconds * 100.0
        if profile and profile.total_seconds
        else 0.0
    )
    milliseconds = sample.milliseconds_per_call if sample else 0.0
    ffi_ms = estimate_ffi_ms(symbol)
    reasons = list(symbol.hazards)
    if not sample:
        reasons.append("no-profile-sample")
    if sample and ffi_ms >= milliseconds:
        reasons.append("ffi-overhead-dominates")
    suitability = "candidate" if not reasons else "refuse"
    bill = monthly_compute_usd
    if bill is None and profile:
        bill = profile.monthly_compute_usd
    savings = None
    if bill is not None and suitability == "candidate":
        effective_reduction = max(0.0, 0.70 - ffi_ms / max(milliseconds, 0.000001))
        savings = round(bill * (cpu_pct / 100.0) * effective_reduction, 2)
    score = cpu_pct * max(milliseconds - ffi_ms, 0.0)
    finding = XrayFinding(
        0,
        symbol.qualified_name,
        str(symbol.path),
        symbol.line,
        symbol.runtime,
        round(cpu_pct, 4),
        round(milliseconds, 4),
        ffi_ms,
        suitability,
        savings,
        tuple(sorted(set(reasons))),
    )
    return score, finding


def scan(
    root: Path,
    *,
    profile_path: Path | None = None,
    monthly_compute_usd: float | None = None,
) -> list[XrayFinding]:
    root = root.resolve()
    profile = load_profile(profile_path) if profile_path else None
    source_files: list[Path]
    if root.is_file():
        source_files = [root]
    else:
        ignored = {".git", ".oxidelift", ".venv", "node_modules", "target", "dist", "build"}
        source_files = sorted(
            path
            for path in root.rglob("*")
            if path.is_file()
            and path.suffix.lower() in {".py", ".ts", ".tsx"}
            and not ignored.intersection(path.parts)
            and not path.name.endswith((".d.ts", "_test.py", ".test.ts", ".spec.ts"))
        )
    ranked: list[tuple[float, XrayFinding]] = []
    for path in source_files:
        try:
            symbols = discover_symbols(path)
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        ranked.extend(_finding(symbol, profile, monthly_compute_usd) for symbol in symbols)
    ranked.sort(key=lambda item: (item[1].suitability != "candidate", -item[0], item[1].symbol))
    return [
        XrayFinding(
            index,
            finding.symbol,
            finding.path,
            finding.line,
            finding.runtime,
            finding.cpu_pct,
            finding.milliseconds_per_call,
            finding.estimated_ffi_ms,
            finding.suitability,
            finding.estimated_monthly_savings_usd,
            finding.hazards,
        )
        for index, (_score, finding) in enumerate(ranked, 1)
    ]


def render_json(findings: list[XrayFinding]) -> str:
    return json.dumps(
        {"schema": "oxidelift.xray/v1", "findings": [item.to_dict() for item in findings]},
        indent=2,
        sort_keys=True,
    )


def render_table(findings: list[XrayFinding]) -> str:
    headers = ("Rank", "Symbol", "CPU %", "ms/call", "FFI ms", "Fit", "Savings/mo", "Reason")
    rows = [
        (
            str(item.rank),
            item.symbol,
            f"{item.cpu_pct:.2f}",
            f"{item.milliseconds_per_call:.3f}",
            f"{item.estimated_ffi_ms:.3f}",
            item.suitability,
            f"${item.estimated_monthly_savings_usd:,.2f}"
            if item.estimated_monthly_savings_usd is not None
            else "-",
            ",".join(item.hazards) or "-",
        )
        for item in findings
    ]
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = min(48, max(widths[index], len(cell)))

    def line(row: tuple[str, ...]) -> str:
        return "  ".join(
            cell[: widths[index]].ljust(widths[index]) for index, cell in enumerate(row)
        )

    separator = "  ".join("-" * width for width in widths)
    return "\n".join((line(headers), separator, *(line(row) for row in rows)))
