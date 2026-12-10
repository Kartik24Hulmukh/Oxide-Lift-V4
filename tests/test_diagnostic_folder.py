"""Tests for oxidelift.diagnostic_folder."""

from __future__ import annotations

import pytest

from oxidelift.diagnostic_folder import (
    MAX_FOLDED_DIAGNOSTICS,
    MAX_SUMMARY_CHARS,
    FoldedDiagnostic,
    classify,
    fold_diagnostics,
    fold_digest,
    redact_text,
    summarize_for_prompt,
)


# ---------------------------------------------------------------------------
# redact_text
# ---------------------------------------------------------------------------


def test_redact_removes_hex_address() -> None:
    assert "<addr>" in redact_text("panicked at 0x7ffec4a2b390")
    assert "0x7ffec4a2b390" not in redact_text("panicked at 0x7ffec4a2b390")


def test_redact_removes_long_hex_digest() -> None:
    hexdigest = "a" * 40
    result = redact_text(f"checksum: {hexdigest}")
    assert hexdigest not in result
    assert "<digest>" in result


def test_redact_removes_path() -> None:
    result = redact_text("error at /home/user/projects/foo/src/main.rs")
    assert "/home/user" not in result
    assert "<path>" in result


def test_redact_removes_string_literal() -> None:
    result = redact_text('expected \"hello\" found \"world\"')
    assert "hello" not in result
    assert "world" not in result
    assert "<str>" in result


def test_redact_removes_integer_literal() -> None:
    result = redact_text("expected 42 got 99")
    assert "42" not in result
    assert "<int>" in result


def test_redact_removes_float_literal() -> None:
    result = redact_text("expected 3.14 got 2.71")
    assert "3.14" not in result
    assert "<float>" in result


def test_redact_removes_email() -> None:
    result = redact_text("contact user@example.com for help")
    assert "user@example.com" not in result


def test_redact_truncates_at_max_summary_chars() -> None:
    long_text = "x" * (MAX_SUMMARY_CHARS + 100)
    result = redact_text(long_text)
    assert len(result) <= MAX_SUMMARY_CHARS
    assert result.endswith("\u2026")


def test_redact_collapses_whitespace() -> None:
    result = redact_text("foo   bar\n\ttab")
    assert "\n" not in result
    assert "\t" not in result
    assert "  " not in result


def test_redact_preserves_error_code() -> None:
    result = redact_text("error[E0308]: mismatched types")
    assert "E0308" in result


# ---------------------------------------------------------------------------
# classify
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("error[E0308]: mismatched types", "E0308"),
        ("error[E0507]: cannot move out of borrowed content", "E0507"),
        ("thread 'main' panicked at 'divide by zero'", "panic:divide-by-zero"),
        ("panicked at 'index out of bounds: len is 0'", "panic:index-out-of-bounds"),
        ("called `Option::unwrap()` on a `None` value", "panic:unwrap-none"),
        ("attempt to add with overflow", "panic:overflow"),
        ("panicked at 'explicit panic'", "panic:other"),
        ("parity mismatch in test case 3", "parity:mismatch"),
        ("completely unrelated line", "unknown"),
    ],
)
def test_classify(line: str, expected: str) -> None:
    assert classify(line) == expected


# ---------------------------------------------------------------------------
# fold_diagnostics
# ---------------------------------------------------------------------------


def test_fold_empty() -> None:
    assert fold_diagnostics() == ()
    assert fold_diagnostics("") == ()


def test_fold_single_error() -> None:
    text = "error[E0308]: mismatched types\n  expected i64, found &str"
    result = fold_diagnostics(text)
    assert len(result) == 1
    assert result[0].code == "E0308"


def test_fold_deduplicates() -> None:
    text = "error[E0308]: mismatched types\nerror[E0308]: mismatched types"
    result = fold_diagnostics(text)
    assert len(result) == 1
    assert result[0].count == 2


def test_fold_distinct_codes() -> None:
    text = (
        "error[E0308]: mismatched types\n"
        "error[E0507]: cannot move out of borrowed content"
    )
    result = fold_diagnostics(text)
    codes = {item.code for item in result}
    assert "E0308" in codes
    assert "E0507" in codes


def test_fold_caps_at_max() -> None:
    lines = "\n".join(
        f"error[E{n:04d}]: unique error {n}" for n in range(MAX_FOLDED_DIAGNOSTICS + 5)
    )
    result = fold_diagnostics(lines)
    assert len(result) <= MAX_FOLDED_DIAGNOSTICS


def test_fold_orders_by_count_descending() -> None:
    text = (
        "error[E0308]: mismatched types\n" * 3
        + "error[E0507]: cannot move out\n"
    )
    result = fold_diagnostics(text)
    assert result[0].count >= result[1].count


def test_fold_multiple_texts_accumulate() -> None:
    a = "error[E0308]: mismatched types"
    b = "error[E0308]: mismatched types"
    result = fold_diagnostics(a, b)
    assert result[0].count == 2


def test_fold_result_is_folded_diagnostic() -> None:
    result = fold_diagnostics("error[E0308]: mismatched types")
    item = result[0]
    assert isinstance(item, FoldedDiagnostic)
    assert item.code
    assert item.summary
    assert item.count >= 1
    assert len(item.digest) == 64


def test_fold_to_dict_has_required_keys() -> None:
    result = fold_diagnostics("error[E0308]: mismatched types")
    d = result[0].to_dict()
    assert set(d) == {"code", "summary", "count", "digest"}


# ---------------------------------------------------------------------------
# fold_digest
# ---------------------------------------------------------------------------


def test_fold_digest_empty() -> None:
    d = fold_digest(())
    assert isinstance(d, str)
    assert len(d) == 64


def test_fold_digest_deterministic() -> None:
    text = "error[E0308]: mismatched types"
    a = fold_digest(fold_diagnostics(text))
    b = fold_digest(fold_diagnostics(text))
    assert a == b


def test_fold_digest_changes_with_code() -> None:
    a = fold_digest(fold_diagnostics("error[E0308]: mismatched types"))
    b = fold_digest(fold_diagnostics("panicked at 'explicit panic'"))
    assert a != b


def test_fold_digest_changes_with_count() -> None:
    single = fold_diagnostics("error[E0308]: mismatched types")
    doubled = fold_diagnostics(
        "error[E0308]: mismatched types\nerror[E0308]: mismatched types"
    )
    assert fold_digest(single) != fold_digest(doubled)


# ---------------------------------------------------------------------------
# summarize_for_prompt
# ---------------------------------------------------------------------------


def test_summarize_for_prompt_empty() -> None:
    assert summarize_for_prompt(()) == "no diagnostics"


def test_summarize_for_prompt_includes_code() -> None:
    text = "error[E0308]: mismatched types"
    folded = fold_diagnostics(text)
    summary = summarize_for_prompt(folded)
    assert "E0308" in summary
    assert "observed" in summary


def test_summarize_for_prompt_has_no_raw_path() -> None:
    text = "error[E0308]: cannot find /home/user/lib.rs"
    folded = fold_diagnostics(text)
    summary = summarize_for_prompt(folded)
    assert "/home/user" not in summary
