from __future__ import annotations

from typing import Any

import pytest

from oxidelift.receipt import SCHEMA, verify_receipt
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
