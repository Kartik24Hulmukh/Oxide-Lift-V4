from __future__ import annotations

import json
import pstats
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast


@dataclass(frozen=True, slots=True)
class ProfileSample:
    symbol: str
    self_seconds: float
    cumulative_seconds: float
    calls: int

    @property
    def milliseconds_per_call(self) -> float:
        return self.self_seconds * 1000.0 / max(self.calls, 1)


@dataclass(frozen=True, slots=True)
class ProfileData:
    samples: tuple[ProfileSample, ...]
    total_seconds: float
    monthly_compute_usd: float | None = None


def _number(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return default
    return float(value)


def _custom_json(document: dict[str, Any]) -> ProfileData:
    raw_samples = document.get("samples", [])
    if not isinstance(raw_samples, list):
        raise ValueError("profile samples must be a list")
    samples: list[ProfileSample] = []
    for raw in raw_samples:
        if not isinstance(raw, dict) or not isinstance(raw.get("symbol"), str):
            raise ValueError("each profile sample requires a symbol")
        calls = max(1, int(_number(raw.get("calls"), 1)))
        self_seconds = max(0.0, _number(raw.get("self_seconds")))
        cumulative = max(self_seconds, _number(raw.get("cumulative_seconds"), self_seconds))
        samples.append(ProfileSample(raw["symbol"], self_seconds, cumulative, calls))
    total = _number(document.get("total_seconds"), sum(item.self_seconds for item in samples))
    monthly = document.get("monthly_compute_usd")
    return ProfileData(
        tuple(samples),
        max(total, sum(item.self_seconds for item in samples)),
        _number(monthly) if monthly is not None else None,
    )


def _speedscope(document: dict[str, Any]) -> ProfileData:
    shared = document.get("shared", {})
    frames = shared.get("frames", []) if isinstance(shared, dict) else []
    profiles = document.get("profiles", [])
    if not isinstance(frames, list) or not isinstance(profiles, list):
        raise ValueError("invalid speedscope profile")
    totals: dict[str, float] = {}
    calls: dict[str, int] = {}
    grand_total = 0.0
    for profile in profiles:
        if not isinstance(profile, dict) or profile.get("type") != "sampled":
            continue
        samples = profile.get("samples", [])
        weights = profile.get("weights", [1.0] * len(samples))
        if not isinstance(samples, list) or not isinstance(weights, list):
            continue
        for stack, weight_raw in zip(samples, weights, strict=False):
            if not isinstance(stack, list) or not stack:
                continue
            weight = _number(weight_raw, 1.0)
            grand_total += weight
            frame_index = stack[-1]
            if not isinstance(frame_index, int) or not 0 <= frame_index < len(frames):
                continue
            frame = frames[frame_index]
            if not isinstance(frame, dict):
                continue
            name = str(frame.get("name", "<unknown>"))
            totals[name] = totals.get(name, 0.0) + weight
            calls[name] = calls.get(name, 0) + 1
    unit = "seconds"
    if profiles and isinstance(profiles[0], dict):
        unit = str(profiles[0].get("unit", "seconds"))
    divisor = {"nanoseconds": 1e9, "microseconds": 1e6, "milliseconds": 1e3}.get(unit, 1.0)
    samples_out = tuple(
        ProfileSample(name, value / divisor, value / divisor, calls[name])
        for name, value in totals.items()
    )
    return ProfileData(samples_out, grand_total / divisor)


def _cpuprofile(document: dict[str, Any]) -> ProfileData:
    """Parse a Node.js ``node --cpu-prof`` (``.cpuprofile``) sampled trace.

    Self time per function is the sum of the ``timeDeltas`` (microseconds)
    recorded against each sample, aggregated by the sampled node's
    ``callFrame.functionName``. No raw argument or return values exist in this
    format, so nothing value-bearing is read.
    """
    nodes = document.get("nodes")
    samples = document.get("samples")
    if not isinstance(nodes, list) or not isinstance(samples, list):
        raise ValueError("invalid cpuprofile document")
    time_deltas_raw = document.get("timeDeltas")
    time_deltas = time_deltas_raw if isinstance(time_deltas_raw, list) else [1.0] * len(samples)
    names: dict[int, str] = {}
    for node in nodes:
        if not isinstance(node, dict):
            continue
        node_id = node.get("id")
        frame = node.get("callFrame")
        if not isinstance(node_id, int) or not isinstance(frame, dict):
            continue
        name = frame.get("functionName") or "(anonymous)"
        names[node_id] = str(name)
    self_micros: dict[str, float] = {}
    calls: dict[str, int] = {}
    for node_id, delta in zip(samples, time_deltas, strict=False):
        if not isinstance(node_id, int):
            continue
        name = names.get(node_id)
        if name is None:
            continue
        self_micros[name] = self_micros.get(name, 0.0) + max(0.0, _number(delta))
        calls[name] = calls.get(name, 0) + 1
    out: list[ProfileSample] = []
    grand_total = 0.0
    for name, micros in self_micros.items():
        seconds = micros / 1e6
        grand_total += seconds
        out.append(ProfileSample(name, seconds, seconds, calls.get(name, 1)))
    return ProfileData(tuple(out), grand_total)


def load_profile(path: Path) -> ProfileData:
    suffix = path.suffix.lower()
    if suffix == ".cpuprofile":
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("cpuprofile must be an object")
        return _cpuprofile(document)
    if suffix in {".json", ".speedscope"}:
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("profile JSON must be an object")
        if "$schema" in document and "speedscope" in str(document["$schema"]):
            return _speedscope(document)
        if "nodes" in document and "timeDeltas" in document:
            return _cpuprofile(document)
        return _custom_json(document)
    stats = pstats.Stats(str(path))
    samples: list[ProfileSample] = []
    stats_data = cast(Any, stats)
    for key, values in stats_data.stats.items():
        filename, _line, function = key
        _primitive, total_calls, self_seconds, cumulative, _callers = values
        samples.append(
            ProfileSample(
                f"{Path(filename).stem}:{function}", self_seconds, cumulative, total_calls
            )
        )
    return ProfileData(tuple(samples), float(stats_data.total_tt))


def match_sample(symbol: str, samples: tuple[ProfileSample, ...]) -> ProfileSample | None:
    exact = [sample for sample in samples if sample.symbol == symbol]
    if exact:
        return max(exact, key=lambda item: item.self_seconds)
    suffix = symbol.rsplit(".", 1)[-1]
    candidates = [
        sample
        for sample in samples
        if sample.symbol.rsplit(":", 1)[-1].rsplit(".", 1)[-1] == suffix
    ]
    return max(candidates, key=lambda item: item.self_seconds) if candidates else None
