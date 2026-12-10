"""Fold raw compiler and verifier diagnostics into bounded, value-free evidence.

Rust compiler output, panic messages and differential counterexamples routinely
contain absolute paths, source excerpts and literal argument values. The Phase 2
invariants forbid any of that from reaching persisted evidence, a log line or a
synthesis prompt.

A :class:`FoldedDiagnostic` keeps only what a synthesizer actually needs in order
to repair generated Rust:

* a stable ``code`` such as ``E0308`` or ``panic:overflow``;
* a redacted single-line ``summary`` with every literal replaced by a type marker;
* an occurrence ``count`` so repeated identical failures collapse to one entry;
* a ``digest`` over the redacted form, so two runs that fail the same way produce
  the same identifier without revealing why.

Everything in this module is pure and deterministic. It performs no I/O.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from oxidelift.util import stable_digest

MAX_SUMMARY_CHARS = 160
"""Hard ceiling on a redacted summary. Longer text is truncated, never wrapped."""

MAX_FOLDED_DIAGNOSTICS = 12
"""Maximum distinct diagnostics retained. Excess entries are dropped, not merged."""

MAX_INPUT_CHARS = 200_000
"""Maximum raw diagnostic text accepted. Longer input is truncated before parsing."""

_UNKNOWN_CODE = "unknown"

_RUST_CODE = re.compile(r"\b(?P<code>E\d{4})\b")
_PANIC = re.compile(r"\bpanicked at\b|\bpanic\b", re.IGNORECASE)
_OVERFLOW = re.compile(r"\b(overflow|underflow)\b", re.IGNORECASE)
_DIVIDE_BY_ZERO = re.compile(r"\bdivide by zero\b|\bdivision by zero\b", re.IGNORECASE)
_INDEX_OUT_OF_BOUNDS = re.compile(r"\bindex out of bounds\b", re.IGNORECASE)
_UNWRAP_NONE = re.compile(r"\bunwrap\(\) on a `?None`?\b|\bcalled `Option::unwrap\(\)`",
                          re.IGNORECASE)
_PARITY = re.compile(r"\bmismatch\b|\bparity\b", re.IGNORECASE)

_ERROR_LINE = re.compile(r"^\s*(?:error|warning)(?:\[[^\]]+\])?\s*:\s*(?P<body>.+)$")

# Redaction patterns, applied in order. Each replaces a value-bearing token with a
# marker that preserves the shape a synthesizer needs and nothing else.
_REDACTIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"0x[0-9a-fA-F]+"), "<addr>"),
    (re.compile(r"\b[0-9a-f]{32,}\b"), "<digest>"),
    (re.compile(r"(?:[A-Za-z]:)?(?:[\\/][\w.\-]+){2,}"), "<path>"),
    (re.compile(r'"(?:[^"\\]|\\.){0,512}"'), "<str>"),
    (re.compile(r"'(?:[^'\\]|\\.){0,512}'"), "<str>"),
    (re.compile(r"\b\d+\.\d+(?:[eE][+-]?\d+)?\b"), "<float>"),
    (re.compile(r"\b\d+\b"), "<int>"),
    (re.compile(r"\S+@\S+\.\S+"), "<redacted>"),
)

_COLLAPSE_SPACE = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class FoldedDiagnostic:
    """One redacted diagnostic class and how often it was observed."""

    code: str
    summary: str
    count: int
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "summary": self.summary,
            "count": self.count,
            "digest": self.digest,
        }


def redact_text(text: str) -> str:
    """Return ``text`` with paths, literals, addresses and digests replaced.

    The result is safe to place in a prompt, a log line or persisted evidence.
    It is truncated to :data:`MAX_SUMMARY_CHARS` and collapsed to one line.
    """
    redacted = text
    for pattern, replacement in _REDACTIONS:
        redacted = pattern.sub(replacement, redacted)
    redacted = _COLLAPSE_SPACE.sub(" ", redacted).strip()
    if len(redacted) > MAX_SUMMARY_CHARS:
        redacted = redacted[: MAX_SUMMARY_CHARS - 1].rstrip() + "\u2026"
    return redacted


def classify(line: str) -> str:
    """Return a stable diagnostic code for one raw line.

    Rust error codes win when present. Otherwise a small set of well-known
    runtime failure kinds is recognised. Unrecognised lines fold to
    ``"unknown"`` rather than leaking their text into the code field.
    """
    match = _RUST_CODE.search(line)
    if match is not None:
        return match.group("code")
    if _DIVIDE_BY_ZERO.search(line):
        return "panic:divide-by-zero"
    if _INDEX_OUT_OF_BOUNDS.search(line):
        return "panic:index-out-of-bounds"
    if _UNWRAP_NONE.search(line):
        return "panic:unwrap-none"
    if _OVERFLOW.search(line):
        return "panic:overflow"
    if _PANIC.search(line):
        return "panic:other"
    if _PARITY.search(line):
        return "parity:mismatch"
    return _UNKNOWN_CODE


def _candidate_lines(text: str) -> list[str]:
    """Return the lines worth folding, in order, without duplicates removed yet."""
    truncated = text[:MAX_INPUT_CHARS]
    selected: list[str] = []
    for raw in truncated.splitlines():
        line = raw.strip()
        if not line:
            continue
        error_line = _ERROR_LINE.match(line)
        if error_line is not None:
            selected.append(line)
            continue
        if _RUST_CODE.search(line) or _PANIC.search(line) or _PARITY.search(line):
            selected.append(line)
    return selected


def fold_diagnostics(*texts: str) -> tuple[FoldedDiagnostic, ...]:
    """Fold raw diagnostic text into at most :data:`MAX_FOLDED_DIAGNOSTICS` entries.

    Entries are ordered by descending count, then by code, then by digest, so the
    result is deterministic for a given input regardless of dictionary ordering.
    Identical redacted diagnostics are merged and counted rather than repeated.
    """
    counts: dict[tuple[str, str], int] = {}
    for text in texts:
        if not text:
            continue
        for line in _candidate_lines(text):
            body_match = _ERROR_LINE.match(line)
            body = body_match.group("body") if body_match is not None else line
            key = (classify(line), redact_text(body))
            counts[key] = counts.get(key, 0) + 1

    folded = [
        FoldedDiagnostic(
            code=code,
            summary=summary,
            count=count,
            digest=stable_digest(("oxidelift.diagnostic.v1", code, summary)),
        )
        for (code, summary), count in counts.items()
    ]
    folded.sort(key=lambda item: (-item.count, item.code, item.digest))
    return tuple(folded[:MAX_FOLDED_DIAGNOSTICS])


def fold_digest(folded: tuple[FoldedDiagnostic, ...]) -> str:
    """Return one stable digest describing a whole folded diagnostic set.

    Two synthesis attempts that fail in exactly the same way share this digest,
    which lets a CEGIS loop detect that it is making no progress without storing
    any diagnostic text.
    """
    parts: list[str] = ["oxidelift.diagnostic-set.v1"]
    for item in folded:
        parts.extend((item.code, item.digest, str(item.count)))
    return stable_digest(parts)


def summarize_for_prompt(folded: tuple[FoldedDiagnostic, ...]) -> str:
    """Render a folded set as bounded plain text suitable for a synthesis prompt.

    The output contains only redacted summaries that already passed
    :func:`redact_text`, so it can be transmitted to an external provider.
    """
    if not folded:
        return "no diagnostics"
    lines = [
        f"{index}. [{item.code}] {item.summary} (observed {item.count}x)"
        for index, item in enumerate(folded, 1)
    ]
    return "\n".join(lines)
