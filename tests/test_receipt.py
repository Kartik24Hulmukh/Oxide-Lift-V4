from __future__ import annotations

import hashlib
from typing import Any

import pytest

from oxidelift.receipt import SCHEMA, verify_artifacts, verify_receipt
from oxidelift.signing import create_private_key, sign_document


def _unsigned_receipt() -> dict[str, Any]:
    return {
        "$schema": SCHEMA,
        "disposition": "verified",
        "target": "score",
        "source_sha256": "a" * 64,
        "generated_files": {"src/lib.rs": "b" * 64},
        "verification": {
            "parity_pct": 100.0,
            "cpu_reduction_pct": 50.0,
            "input_sha256": "sha256:" + "c" * 64,
            "sandbox": {"effective": "isolated", "network_isolated": True},
        },
        "thresholds": {
            "minimum_parity_pct": 100.0,
            "minimum_cpu_reduction_pct": 40.0,
        },
    }


def test_verification_receipt_requires_complete_production_fields(tmp_path) -> None:
    key = create_private_key(tmp_path / "key.pem")
    document = sign_document(_unsigned_receipt(), key)

    assert verify_receipt(document)[0]

    for field in ("target", "source_sha256", "generated_files", "verification", "thresholds"):
        malformed = _unsigned_receipt()
        del malformed[field]
        assert not verify_receipt(sign_document(malformed, key))[0]
    malformed_signature = dict(document)
    del malformed_signature["signature"]
    assert not verify_receipt(malformed_signature)[0]


def test_verification_receipt_requires_valid_input_and_file_digests(tmp_path) -> None:
    key = create_private_key(tmp_path / "key.pem")
    malformed = _unsigned_receipt()
    del malformed["verification"]["input_sha256"]
    assert not verify_receipt(sign_document(malformed, key))[0]

    for location, invalid_digest in (
        (("source_sha256",), "invalid-digest"),
        (("generated_files", "src/lib.rs"), "invalid-digest"),
        (("verification", "input_sha256"), "sha256:invalid-digest"),
    ):
        malformed = _unsigned_receipt()
        section = malformed
        for component in location[:-1]:
            section = section[component]
        section[location[-1]] = invalid_digest
        assert not verify_receipt(sign_document(malformed, key))[0]


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        ("thresholds", "minimum_parity_pct", 99.0),
        ("thresholds", "minimum_cpu_reduction_pct", 39.9),
        ("verification", "parity_pct", 99.0),
        ("verification", "cpu_reduction_pct", 39.9),
    ],
)
def test_verification_receipt_rejects_failed_production_thresholds(
    tmp_path, section: str, field: str, value: float
) -> None:
    key = create_private_key(tmp_path / "key.pem")
    document = _unsigned_receipt()
    document[section][field] = value

    assert not verify_receipt(sign_document(document, key))[0]


@pytest.mark.parametrize(
    "sandbox",
    [
        {"effective": "unconfined", "network_isolated": False},
        {"effective": "unconfined", "network_isolated": True},
        {"effective": "isolated", "network_isolated": 1},
    ],
)
def test_verification_receipt_rejects_unisolated_verification(tmp_path, sandbox) -> None:
    key = create_private_key(tmp_path / "key.pem")
    document = _unsigned_receipt()
    document["verification"]["sandbox"] = sandbox

    assert not verify_receipt(sign_document(document, key))[0]


def test_verification_receipt_requires_allowlisted_signer_when_configured(tmp_path) -> None:
    key = create_private_key(tmp_path / "key.pem")
    attacker_key = create_private_key(tmp_path / "attacker.pem")
    document = sign_document(_unsigned_receipt(), attacker_key)
    trusted_key_id = sign_document(_unsigned_receipt(), key)["signature"]["key_id"]

    assert verify_receipt(document)[0]
    assert not verify_receipt(document, {trusted_key_id})[0]
    assert verify_receipt(document, {document["signature"]["key_id"]})[0]


@pytest.mark.parametrize(
    ("relative_path", "artifact_setup", "expected_message"),
    [
        ("src/lib.rs", "matching", "match"),
        ("src/lib.rs", "modified", "digest mismatch"),
        ("src/lib.rs", "missing", "missing"),
        ("../outside", "traversal", "safe relative path"),
        ("<absolute>", "absolute", "safe relative path"),
        ("src/lib.rs", "extra", "unlisted files"),
        ("C:\\generated\\src.rs", "windows-absolute", "safe relative path"),
    ],
)
def test_verification_receipt_binds_artifacts(
    tmp_path, relative_path: str, artifact_setup: str, expected_message: str
) -> None:
    key = create_private_key(tmp_path / "key.pem")
    artifacts = tmp_path / "artifacts"
    artifacts.mkdir()
    content = b"generated source"
    actual_path = relative_path
    if artifact_setup == "absolute":
        actual_path = str((tmp_path / "outside").resolve())
    if artifact_setup not in {"missing", "traversal", "absolute"}:
        output = artifacts / "src/lib.rs"
        output.parent.mkdir()
        output.write_bytes(content)
    if artifact_setup == "modified":
        (artifacts / "src/lib.rs").write_bytes(b"modified source")
    if artifact_setup == "traversal":
        (tmp_path / "outside").write_bytes(content)
    if artifact_setup == "extra":
        (artifacts / "extra.txt").write_text("extra", encoding="utf-8")
    if artifact_setup == "matching":
        (artifacts / "Cargo.lock").write_text("lock", encoding="utf-8")
        (artifacts / "target").mkdir()
        (artifacts / "target/cache").write_text("cache", encoding="utf-8")
    generated_files = {actual_path: hashlib.sha256(content).hexdigest()}
    document = sign_document({**_unsigned_receipt(), "generated_files": generated_files}, key)

    ok, message = verify_artifacts(document, artifacts)
    assert (expected_message == "match") is ok
    assert expected_message in message
