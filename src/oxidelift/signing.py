from __future__ import annotations

import base64
import json
import os
import re
from collections.abc import Collection
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from oxidelift.util import atomic_write, canonical_json, sha256_bytes

_SIGNATURE_FIELD = "signature"
_KEY_ID_PATTERN = re.compile(r"sha256:[0-9a-f]{64}")


def validate_key_id(value: str) -> str:
    if _KEY_ID_PATTERN.fullmatch(value) is None:
        raise ValueError("trusted key id must match sha256:<64 lowercase hex characters>")
    return value


def public_key_info(path: Path) -> dict[str, str]:
    key = load_private_key(path)
    public_raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "key_id": f"sha256:{sha256_bytes(public_raw)}",
        "public_key": base64.b64encode(public_raw).decode("ascii"),
    }


def _payload_bytes(document: dict[str, Any]) -> bytes:
    unsigned = {key: value for key, value in document.items() if key != _SIGNATURE_FIELD}
    return canonical_json(unsigned).encode("ascii")


def create_private_key(path: Path) -> Ed25519PrivateKey:
    if path.exists():
        return load_private_key(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    atomic_write(path, pem, mode=0o600)
    return key


def load_private_key(path: Path) -> Ed25519PrivateKey:
    if not path.is_file():
        raise ValueError(f"signing key does not exist: {path}")
    if os.name != "nt" and path.stat().st_mode & 0o077:
        raise PermissionError(f"signing key permissions must be 0600: {path}")
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("signing key is not Ed25519")
    return key


def sign_document(document: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
    signed = {
        key_name: value
        for key_name, value in document.items()
        if key_name != _SIGNATURE_FIELD
    }
    public_raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    signature = key.sign(_payload_bytes(signed))
    signed[_SIGNATURE_FIELD] = {
        "algorithm": "Ed25519",
        "key_id": f"sha256:{sha256_bytes(public_raw)}",
        "public_key": base64.b64encode(public_raw).decode("ascii"),
        "value": base64.b64encode(signature).decode("ascii"),
    }
    return signed


def verify_document(
    document: dict[str, Any],
    trusted_key_ids: Collection[str] | None = None,
) -> tuple[bool, str]:
    if trusted_key_ids is not None:
        try:
            for key_id in trusted_key_ids:
                validate_key_id(key_id)
        except (TypeError, ValueError):
            return False, "invalid trusted key id"
    signature = document.get(_SIGNATURE_FIELD)
    if not isinstance(signature, dict):
        return False, "signature field is missing"
    if signature.get("algorithm") != "Ed25519":
        return False, "unsupported signature algorithm"
    try:
        public_raw = base64.b64decode(str(signature["public_key"]), validate=True)
        signature_raw = base64.b64decode(str(signature["value"]), validate=True)
        expected_key_id = f"sha256:{sha256_bytes(public_raw)}"
        if signature.get("key_id") != expected_key_id:
            return False, "key id does not match embedded public key"
        Ed25519PublicKey.from_public_bytes(public_raw).verify(
            signature_raw, _payload_bytes(document)
        )
    except (KeyError, TypeError, ValueError, InvalidSignature):
        return False, "invalid Ed25519 signature"
    if trusted_key_ids is not None and expected_key_id not in trusted_key_ids:
        return False, f"signer key is not trusted: {expected_key_id}"
    return True, expected_key_id


def write_signed(path: Path, document: dict[str, Any], key_path: Path) -> dict[str, Any]:
    signed = sign_document(document, create_private_key(key_path))
    atomic_write(path, json.dumps(signed, indent=2, sort_keys=True) + "\n")
    return signed
