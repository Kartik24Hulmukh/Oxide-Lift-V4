"""Regression tests for host kernel-release handling in collector evidence.

Tests that simulate Linux on a non-Linux host must not leak the real host
release string into signed evidence. The evidence schema stays strict; the
producer omits anything that does not fit it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from oxidelift.shadow import collector
from oxidelift.shadow.collector import verify_collector_evidence
from oxidelift.signing import create_private_key, public_key_info


def test_linux_style_release_is_retained(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(collector.platform, "release", lambda: "6.8.0-1017-azure")
    assert collector._kernel_release() == "6.8.0-1017-azure"


@pytest.mark.parametrize(
    "release",
    [
        "",
        "10 Pro",
        "6.8.0\n-evil",
        "6.8.0\x00",
        "kernel;rm",
        "x" * 129,
    ],
)
def test_unsuitable_release_is_omitted(monkeypatch: pytest.MonkeyPatch, release: str) -> None:
    monkeypatch.setattr(collector.platform, "release", lambda: release)
    assert collector._kernel_release() is None


def test_release_lookup_failure_is_omitted(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken() -> str:
        raise OSError("host lookup failed")

    monkeypatch.setattr(collector.platform, "release", broken)
    assert collector._kernel_release() is None


def test_simulated_linux_refusal_is_valid_with_unsuitable_host_release(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    evidence_path = tmp_path / "refusal.json"
    monkeypatch.setattr(collector.sys, "platform", "linux")
    monkeypatch.setattr(collector.platform, "release", lambda: "10 Pro")
    monkeypatch.setattr(collector, "_is_privileged", lambda: True)
    monkeypatch.setattr(collector, "_current_rss_bytes", lambda: 1)

    code, report = collector.run_collector(
        enabled=True,
        object_path=None,
        expected_sha256=None,
        binary_path=None,
        expected_binary_sha256=None,
        evidence_path=evidence_path,
        signing_key=key,
        btf_path=tmp_path / "missing-btf",
    )

    assert code == 5
    assert report["reason_code"] == "missing_btf"
    assert report["kernel"] is None
    document = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert document["kernel"] is None
    valid, _ = verify_collector_evidence(document, {public_key_info(key)["key_id"]})
    assert valid


def test_evidence_validator_still_rejects_malformed_kernel(tmp_path: Path) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    with pytest.raises(ValueError, match="invalid kernel version"):
        collector.write_collector_evidence(
            tmp_path / "bad.json",
            key,
            disposition="refused",
            reason_code="missing_btf",
            checks={
                "linux": True,
                "privileged": True,
                "btf": False,
                "resources": True,
                "object": False,
                "binary": False,
            },
            limits=collector.CollectorLimits(),
            kernel="10 Pro",
        )
