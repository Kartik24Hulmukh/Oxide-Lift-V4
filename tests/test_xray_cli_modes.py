from __future__ import annotations

import json

import pytest

from oxidelift import cli
from oxidelift.xray import STATIC_NOTE


def test_xray_quick_json_is_explicitly_static(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert (
        cli.main(
            [
                "xray",
                "examples/python_hotpath/hotpath.py",
                "--quick",
                "--format",
                "json",
            ]
        )
        == 0
    )
    document = json.loads(capsys.readouterr().out)
    findings = {item["symbol"]: item for item in document["findings"]}
    assert findings["score_batch"]["source"] == "static-estimate"
    assert findings["score_batch"]["suitability"] == "candidate"
    assert findings["score_batch"]["estimated_monthly_savings_usd"] is None
    assert findings["tiny"]["suitability"] == "refuse"


def test_xray_quick_markdown_labels_estimate(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert (
        cli.main(
            [
                "xray",
                "examples/python_hotpath/hotpath.py",
                "--quick",
                "--format",
                "markdown",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    assert output.startswith("| Rank | Symbol |")
    assert STATIC_NOTE in output
