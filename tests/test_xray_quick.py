from __future__ import annotations

import json
from pathlib import Path

from oxidelift.profile import load_profile
from oxidelift.source import discover_symbols
from oxidelift.xray import STATIC_NOTE, render_json, render_markdown, render_table, scan

PY_SOURCE = '''\
import hashlib
import json


def normalise(lines: list[str]) -> list[str]:
    out: list[str] = []
    for line in lines:
        record = json.loads(line)
        out.append(hashlib.sha256(line.encode()).hexdigest())
    return out


def pairwise(values: list[float]) -> float:
    total = 0.0
    for left in values:
        for right in values:
            total += left * right
    return total


def tiny(value: int) -> int:
    return value + 1
'''

TS_SOURCE = """\
export function bucket(lines: string[]): number {
  let total = 0;
  for (const line of lines) {
    const record = JSON.parse(line);
    total += record.ms % 7;
  }
  return total;
}

export function add(a: number, b: number): number {
  return a + b;
}
"""


def _write(tmp_path: Path) -> Path:
    (tmp_path / "work.py").write_text(PY_SOURCE, encoding="utf-8")
    (tmp_path / "work.ts").write_text(TS_SOURCE, encoding="utf-8")
    return tmp_path


def test_python_loop_depth_and_signals(tmp_path: Path) -> None:
    path = _write(tmp_path) / "work.py"
    symbols = {item.name: item for item in discover_symbols(path)}
    assert symbols["normalise"].loop_depth == 1
    assert {"json", "hash", "bytes"} <= set(symbols["normalise"].signals)
    assert symbols["normalise"].is_batch_kernel
    assert symbols["pairwise"].loop_depth == 2
    assert symbols["pairwise"].is_batch_kernel
    assert symbols["tiny"].loop_depth == 0
    assert not symbols["tiny"].is_batch_kernel


def test_python_comprehension_counts_as_loop(tmp_path: Path) -> None:
    path = tmp_path / "comp.py"
    path.write_text(
        "def squares(values: list[int]) -> list[int]:\n"
        "    return [v * v for v in values]\n",
        encoding="utf-8",
    )
    (symbol,) = discover_symbols(path)
    assert symbol.loop_depth == 1
    assert "numeric" in symbol.signals


def test_typescript_loop_depth_and_signals(tmp_path: Path) -> None:
    path = _write(tmp_path) / "work.ts"
    symbols = {item.name: item for item in discover_symbols(path)}
    assert symbols["bucket"].loop_depth == 1
    assert "json" in symbols["bucket"].signals
    assert symbols["bucket"].is_batch_kernel
    assert symbols["add"].loop_depth == 0
    assert not symbols["add"].is_batch_kernel


def test_quick_scan_ranks_batch_kernels_without_profile(tmp_path: Path) -> None:
    findings = scan(_write(tmp_path), quick=True)
    by_symbol = {item.symbol: item for item in findings}
    for name in ("normalise", "pairwise", "bucket"):
        assert by_symbol[name].suitability == "candidate"
        assert by_symbol[name].source == "static-estimate"
    for name in ("tiny", "add"):
        assert by_symbol[name].suitability == "refuse"
        assert "static-no-batch-work" in by_symbol[name].hazards
    candidates = [item for item in findings if item.suitability == "candidate"]
    assert [item.rank for item in candidates] == list(range(1, len(candidates) + 1))


def test_quick_scan_never_reports_measured_metrics(tmp_path: Path) -> None:
    for item in scan(_write(tmp_path), quick=True):
        assert item.cpu_pct == 0.0
        assert item.milliseconds_per_call == 0.0
        assert item.estimated_monthly_savings_usd is None


def test_quick_is_ignored_when_profile_present() -> None:
    root = Path("examples/python_hotpath")
    findings = scan(root, profile_path=root / "profile.json", quick=True)
    by_symbol = {item.symbol: item for item in findings}
    assert by_symbol["score_batch"].source == "measured"
    assert by_symbol["score_batch"].suitability == "candidate"


def test_default_scan_without_profile_is_unchanged(tmp_path: Path) -> None:
    findings = scan(_write(tmp_path))
    assert findings
    for item in findings:
        assert item.suitability == "refuse"
        assert "no-profile-sample" in item.hazards
        assert item.source == "no-profile"


def test_renderers_label_static_estimates(tmp_path: Path) -> None:
    findings = scan(_write(tmp_path), quick=True)
    assert STATIC_NOTE in render_table(findings)
    markdown = render_markdown(findings)
    assert markdown.startswith("| Rank | Symbol |")
    assert STATIC_NOTE in markdown
    document = json.loads(render_json(findings))
    assert all(item["source"] == "static-estimate" for item in document["findings"])


def test_quick_scan_skips_unparseable_files(tmp_path: Path) -> None:
    (tmp_path / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    (tmp_path / "ok.py").write_text(PY_SOURCE, encoding="utf-8")
    names = {item.symbol for item in scan(tmp_path, quick=True)}
    assert "normalise" in names


def test_cpuprofile_aggregates_self_time(tmp_path: Path) -> None:
    document = {
        "nodes": [
            {"id": 1, "callFrame": {"functionName": "(root)"}, "children": [2, 3]},
            {"id": 2, "callFrame": {"functionName": "bucket"}},
            {"id": 3, "callFrame": {"functionName": ""}},
        ],
        "startTime": 0,
        "endTime": 9000,
        "samples": [2, 2, 3, 2, 99],
        "timeDeltas": [1000, 2000, 500, 3000, 400],
    }
    path = tmp_path / "trace.cpuprofile"
    path.write_text(json.dumps(document), encoding="utf-8")
    data = load_profile(path)
    by_symbol = {item.symbol: item for item in data.samples}
    assert by_symbol["bucket"].self_seconds == 0.006
    assert by_symbol["bucket"].calls == 3
    assert by_symbol["(anonymous)"].self_seconds == 0.0005
    assert abs(data.total_seconds - 0.0065) < 1e-12


def test_cpuprofile_detected_in_json_suffix(tmp_path: Path) -> None:
    document = {
        "nodes": [{"id": 1, "callFrame": {"functionName": "work"}}],
        "samples": [1],
        "timeDeltas": [250],
    }
    path = tmp_path / "trace.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    (sample,) = load_profile(path).samples
    assert sample.symbol == "work"


def test_cpuprofile_rejects_malformed(tmp_path: Path) -> None:
    path = tmp_path / "bad.cpuprofile"
    path.write_text(json.dumps({"nodes": "x", "samples": []}), encoding="utf-8")
    try:
        load_profile(path)
    except ValueError:
        return
    raise AssertionError("malformed cpuprofile must be refused")
