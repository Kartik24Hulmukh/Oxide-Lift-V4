from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from oxidelift import cli
from oxidelift.shadow import collector
from oxidelift.shadow.collector import (
    EVENT_SCHEMA,
    CollectorLimits,
    collector_event_to_shadow,
    ingest_fixture,
    overhead_within_budget,
    validate_collector_event,
    verify_collector_evidence,
)
from oxidelift.signing import create_private_key, public_key_info
from oxidelift.util import canonical_json, sha256_file


def _event(**overrides: object) -> dict[str, object]:
    value: dict[str, object] = {
        "schema": EVENT_SCHEMA,
        "monotonic_ns": 10_000,
        "pid": 7,
        "tid": 8,
        "cgroup_id": None,
        "address_family": "ipv4",
        "transport": "tcp",
        "local_port": 443,
        "remote_port": 50_000,
        "byte_count": 128,
        "direction": "ingress",
        "correlation_id": "a" * 32,
    }
    value.update(overrides)
    return value


def test_collector_event_schema_rejects_unknown_fields_and_invalid_values() -> None:
    assert validate_collector_event(_event())
    assert not validate_collector_event({**_event(), "request": "secret"})
    assert not validate_collector_event(_event(pid=True))
    assert not validate_collector_event(_event(local_port=65_536))
    assert not validate_collector_event(_event(correlation_id="not-opaque"))
    assert not validate_collector_event(_event(schema="v2"))
    assert not validate_collector_event(_event(monotonic_ns=True))
    assert not validate_collector_event(_event(address_family=["ipv4"]))
    with pytest.raises(ValueError, match="UTC timestamp"):
        collector_event_to_shadow(_event(), captured_at="203.0.113.92")


def test_fixture_conversion_persists_only_value_free_opaque_route() -> None:
    ip_sentinel = "203.0.113.92"
    payload_sentinel = "fixture-secret-payload"
    event = collector_event_to_shadow(
        _event(correlation_id="b" * 32),
        captured_at=collector.FIXTURE_CAPTURED_AT,
    )
    serialized = canonical_json(event.to_dict())
    assert event.source == "ebpf"
    assert event.route == "/{opaque}"
    assert event.request_size_bucket == "<=128"
    assert payload_sentinel not in serialized
    assert ip_sentinel not in serialized
    assert "correlation_id" not in serialized
    assert "local_port" not in serialized
    assert "remote_port" not in serialized
    assert validate_collector_event(_event(ip_address=ip_sentinel)) is False


def test_run_is_disabled_by_default_and_writes_signed_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    evidence_path = tmp_path / "evidence.json"
    monkeypatch.setattr(collector, "capability_report", lambda *args, **kwargs: {
        "linux": True,
        "kernel": "test-kernel",
        "privileged": True,
        "btf": True,
        "btf_path": None,
        "resources": True,
        "current_rss_bytes": 1,
        "limits": CollectorLimits().to_dict(),
    })
    monkeypatch.setattr(
        collector.subprocess,
        "run",
        lambda *args, **kwargs: pytest.fail("disabled mode must not spawn a process"),
    )

    assert cli.main(
        [
            "shadow", "collector", "run",
            "--evidence-out", str(evidence_path),
            "--signing-key", str(key),
        ]
    ) == 5
    document = json.loads(evidence_path.read_text(encoding="utf-8"))
    valid, _ = verify_collector_evidence(document, {public_key_info(key)["key_id"]})
    assert valid
    assert document["reason_code"] == "disabled_by_default"
    assert document["disposition"] == "refused"
    capsys.readouterr()
    assert cli.main(
        [
            "shadow",
            "collector",
            "verify-evidence",
            str(evidence_path),
            "--trusted-key-id",
            public_key_info(key)["key_id"],
        ]
    ) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True


def test_doctor_refuses_unsupported_os(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(collector.sys, "platform", "darwin")
    report, reason = collector.doctor(btf_path=tmp_path / "missing-btf")
    assert reason == "unsupported_os"
    assert report["linux"] is False
    assert report["environment_ready"] is False


@pytest.mark.parametrize("system", ["darwin", "win32"])
def test_privilege_check_refuses_non_linux_platform(
    system: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(collector.sys, "platform", system)
    assert collector._is_privileged() is False


def test_doctor_reports_missing_btf_and_insufficient_privilege(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(collector.sys, "platform", "linux")
    monkeypatch.setattr(collector, "_is_privileged", lambda: False)
    report, reason = collector.doctor(btf_path=tmp_path / "missing-btf")
    assert reason == "insufficient_privilege"
    assert report["btf"] is False
    assert report["privileged"] is False

    monkeypatch.setattr(collector, "_is_privileged", lambda: True)
    _, reason = collector.doctor(btf_path=tmp_path / "missing-btf")
    assert reason == "missing_btf"


def test_doctor_distinguishes_host_capabilities_from_attach_readiness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    btf = tmp_path / "vmlinux"
    btf.touch()
    monkeypatch.setattr(collector.sys, "platform", "linux")
    monkeypatch.setattr(collector, "_is_privileged", lambda: True)
    monkeypatch.setattr(collector, "_current_rss_bytes", lambda: 1)

    report, reason = collector.doctor(btf_path=btf)

    assert reason is None
    assert report["environment_ready"] is True
    assert report["attach_backend_available"] is False
    assert "ready" not in report


def test_fixture_drops_malformed_records_and_saturates_queue(tmp_path: Path) -> None:
    fixture = tmp_path / "events.jsonl"
    output = tmp_path / "events.out.jsonl"
    fixture.write_text(
        "\n".join(
            [
                canonical_json(_event()),
                canonical_json(_event(direction="egress")),
                '{"schema":"bad","local_ip":"198.51.100.12","secret":"fixture-secret-payload"}',
                '{"schema":"bad","schema":"duplicate"}',
                "x" * (1024 * 1024 + 1),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    result = ingest_fixture(
        fixture,
        output=output,
        limits=CollectorLimits(max_events=1),
    )
    persisted = output.read_text(encoding="utf-8")
    assert result["mode"] == "fixture"
    assert result["kernel_attach_tested"] is False
    assert result["ok"] is False
    assert result["events"] == 1
    assert result["malformed"] == 2
    assert result["oversized"] == 1
    assert result["spool"]["dropped_queue_full"] == 1
    assert "198.51.100.12" not in persisted
    assert "fixture-secret-payload" not in persisted
    assert "local_ip" not in persisted
    assert result["measured_work_ns"] > 0
    assert result["spool"]["overhead_ns"] > 0


def test_policy_rejects_looser_limits_without_explicit_opt_in() -> None:
    with pytest.raises(ValueError, match="explicit bounded opt-in"):
        CollectorLimits(max_events=1001)
    with pytest.raises(ValueError, match="allowed policy"):
        CollectorLimits(max_overhead_pct=2.1)
    limits = CollectorLimits(
        max_events=1001,
        allow_looser_limits=True,
    )
    assert limits.to_dict()["looser_limits_opt_in"] is True
    assert overhead_within_budget(1.99, CollectorLimits())
    assert not overhead_within_budget(2.01, CollectorLimits())


def test_linux_attach_integration_is_skipped_without_an_approved_object() -> None:
    if not collector.sys.platform.startswith("linux"):
        pytest.skip("eBPF attachment is Linux-only")
    report, _ = collector.doctor()
    if not report["linux"] or not report["privileged"] or not report["btf"]:
        pytest.skip("kernel attach unavailable: requires Linux, BTF, and root/CAP_BPF")
    pytest.skip("no reproducibly built, approved attach object is shipped; no attach is claimed")


def test_signed_evidence_rejects_tampering_and_untrusted_signer(tmp_path: Path) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    evidence_path = tmp_path / "evidence.json"
    monkeypatch_report = {
        "linux": False,
        "kernel": None,
        "privileged": False,
        "btf": False,
        "btf_path": None,
        "resources": True,
        "current_rss_bytes": None,
        "limits": CollectorLimits().to_dict(),
    }
    evidence = collector._evidence(
        disposition="refused",
        reason_code="unsupported_os",
        checks=collector._checks(monkeypatch_report, object_ok=True, binary_ok=True),
        limits=CollectorLimits(),
        kernel=None,
    )
    from oxidelift.signing import write_signed

    signed = write_signed(evidence_path, evidence, key)
    trusted_id = public_key_info(key)["key_id"]
    assert verify_collector_evidence(signed, {trusted_id})[0]
    assert not verify_collector_evidence(signed, {"sha256:" + "0" * 64})[0]
    signed["reason_code"] = "ready"
    assert not verify_collector_evidence(signed, {trusted_id})[0]


def test_enabled_run_refuses_missing_btf_without_starting_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    object_file = tmp_path / "collector.o"
    object_file.write_bytes(b"fixture object is not loadable")
    binary = tmp_path / "collector"
    binary.write_text("not executed", encoding="utf-8")
    monkeypatch.setattr(collector.sys, "platform", "linux")
    monkeypatch.setattr(collector, "_is_privileged", lambda: True)
    monkeypatch.setattr(collector, "_current_rss_bytes", lambda: 1)
    monkeypatch.setattr(
        collector.subprocess,
        "run",
        lambda *args, **kwargs: pytest.fail("missing BTF must prevent collector launch"),
    )
    code, report = collector.run_collector(
        enabled=True,
        object_path=object_file,
        expected_sha256=sha256_file(object_file),
        binary_path=binary,
        expected_binary_sha256=sha256_file(binary),
        evidence_path=tmp_path / "refusal.json",
        signing_key=key,
        btf_path=tmp_path / "missing-btf",
    )
    assert code == 5
    assert report["reason_code"] == "missing_btf"


def test_enabled_run_refuses_unverified_controller_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    object_file = tmp_path / "collector.o"
    object_file.write_bytes(b"test object")
    binary = tmp_path / "collector"
    binary.write_bytes(b"unverified controller")
    monkeypatch.setattr(
        collector,
        "capability_report",
        lambda *args, **kwargs: {
            "linux": True,
            "kernel": "test-kernel",
            "privileged": True,
            "btf": True,
            "btf_path": None,
            "resources": True,
            "current_rss_bytes": 1,
            "limits": CollectorLimits().to_dict(),
        },
    )
    monkeypatch.setattr(
        collector.subprocess,
        "run",
        lambda *args, **kwargs: pytest.fail("unverified controller must not start"),
    )
    code, report = collector.run_collector(
        enabled=True,
        object_path=object_file,
        expected_sha256=sha256_file(object_file),
        binary_path=binary,
        expected_binary_sha256="0" * 64,
        evidence_path=tmp_path / "refusal.json",
        signing_key=key,
    )
    assert code == 5
    assert report["reason_code"] == "collector_binary_unverified"


def test_controller_uses_no_shell_and_timeout_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    object_file = tmp_path / "collector.o"
    object_file.write_bytes(b"verified test artifact")
    binary = tmp_path / "collector"
    binary.write_text("test binary marker", encoding="utf-8")
    monkeypatch.setattr(collector.sys, "platform", "linux")
    monkeypatch.setattr(collector, "_is_privileged", lambda: True)
    monkeypatch.setattr(collector, "_current_rss_bytes", lambda: 1)
    monkeypatch.setattr(
        collector,
        "capability_report",
        lambda *args, **kwargs: {
            "linux": True,
            "kernel": "test-kernel",
            "privileged": True,
            "btf": True,
            "btf_path": None,
            "resources": True,
            "current_rss_bytes": 1,
            "limits": CollectorLimits().to_dict(),
        },
    )
    observed: dict[str, object] = {}

    def timeout(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        observed.update(kwargs)
        raise subprocess.TimeoutExpired(args[0], 30)

    monkeypatch.setattr(collector.subprocess, "run", timeout)
    code, report = collector.run_collector(
        enabled=True,
        object_path=object_file,
        expected_sha256=sha256_file(object_file),
        binary_path=binary,
        expected_binary_sha256=sha256_file(binary),
        evidence_path=tmp_path / "refusal.json",
        signing_key=key,
    )
    assert code == 5
    assert report["reason_code"] == "collector_runtime_refused"
    assert observed["shell"] is False
    assert observed["stdin"] is subprocess.DEVNULL
    assert observed["env"] == {}


def test_zero_exit_from_untrusted_controller_is_not_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / "key.pem"
    create_private_key(key)
    object_file = tmp_path / "collector.o"
    object_file.write_bytes(b"test object")
    binary = tmp_path / "collector"
    binary.write_bytes(b"not an audited controller")
    monkeypatch.setattr(
        collector,
        "capability_report",
        lambda *args, **kwargs: {
            "linux": True,
            "kernel": "test-kernel",
            "privileged": True,
            "btf": True,
            "btf_path": None,
            "resources": True,
            "current_rss_bytes": 1,
            "limits": CollectorLimits().to_dict(),
        },
    )
    monkeypatch.setattr(
        collector.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0),
    )
    code, report = collector.run_collector(
        enabled=True,
        object_path=object_file,
        expected_sha256=sha256_file(object_file),
        binary_path=binary,
        expected_binary_sha256=sha256_file(binary),
        evidence_path=tmp_path / "refusal.json",
        signing_key=key,
    )
    assert code == 5
    assert report["ready"] is False
    assert report["reason_code"] == "no_audited_attach_backend"
    assert report["evidence"]["disposition"] == "refused"


def test_cli_fixture_mode_is_deterministic_and_does_not_claim_kernel_proof(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fixture = tmp_path / "event.jsonl"
    fixture.write_text(canonical_json(_event()) + "\n", encoding="utf-8")
    output = tmp_path / "events.jsonl"
    assert cli.main(
        [
            "shadow",
            "collector",
            "ingest-fixture",
            str(fixture),
            "--output",
            str(output),
        ]
    ) == 0
    first = output.read_text(encoding="utf-8")
    summary = json.loads(capsys.readouterr().out)
    assert summary["kernel_attach_tested"] is False
    assert summary["measured_work_ns"] > 0
    assert cli.main(
        [
            "shadow",
            "collector",
            "ingest-fixture",
            str(fixture),
            "--output",
            str(output),
        ]
    ) == 0
    assert output.read_text(encoding="utf-8") == first


def test_fixture_cli_returns_nonzero_when_records_are_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fixture = tmp_path / "oversized.jsonl"
    fixture.write_text("x" * (1024 * 1024 + 1), encoding="utf-8")

    assert cli.main(["shadow", "collector", "ingest-fixture", str(fixture)]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["oversized"] == 1
    assert result["ok"] is False
