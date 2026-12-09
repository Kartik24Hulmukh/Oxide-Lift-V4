from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from oxidelift.shadow import cow_lifecycle
from oxidelift.shadow.cow_lifecycle import (
    CowControlError,
    LocalCowControl,
    create_local_control,
    destroy_local_control,
    load_local_control,
    verify_local_cleanup,
)
from oxidelift.shadow.provider_policy import BRANCH_PREFIX
from oxidelift.signing import create_private_key, public_key_info, write_signed


def _workspace(tmp_path: Path) -> tuple[Path, Path, Path, Path, str]:
    root = tmp_path / "branches"
    source_root = tmp_path / "sources"
    source = source_root / "database"
    root.mkdir()
    source.mkdir(parents=True)
    (source / "seed.sql").write_text("CREATE TABLE sample;\n", encoding="utf-8")
    key = tmp_path / "signing-key.pem"
    create_private_key(key)
    key_id = public_key_info(key)["key_id"]
    manifest = tmp_path / "control.json"
    return root, source_root, key, manifest, key_id


def _create(tmp_path: Path) -> tuple[Path, Path, Path, str, LocalCowControl]:
    root, source_root, key, manifest, key_id = _workspace(tmp_path)
    control = create_local_control(
        root=root,
        source_root=source_root,
        source="database",
        ttl_seconds=900,
        manifest_path=manifest,
        signing_key=key,
    )
    return root, key, manifest, key_id, control


def _resign(
    manifest: Path, key: Path, mutator: Callable[[dict[str, Any]], None]
) -> None:
    loaded = json.loads(manifest.read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    document: dict[str, Any] = loaded
    document.pop("signature")
    mutator(document)
    write_signed(manifest, document, key)


def _expire(document: dict[str, Any]) -> None:
    created = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=1)
    document["created_at"] = created.isoformat().replace("+00:00", "Z")
    document["expires_at"] = (created + timedelta(seconds=900)).isoformat().replace(
        "+00:00", "Z"
    )


def test_create_persists_signed_value_free_control_state(tmp_path: Path) -> None:
    root, _key, manifest, key_id, control = _create(tmp_path)
    document = json.loads(manifest.read_text(encoding="utf-8"))
    assert control.branch_id.startswith(BRANCH_PREFIX)
    assert (root / control.branch_id / "seed.sql").is_file()
    assert set(document) == {
        "$schema",
        "branch_id",
        "branch_root_sha256",
        "created_at",
        "expires_at",
        "ownership_nonce_sha256",
        "provider",
        "source_sha256",
        "ttl_seconds",
        "signature",
    }
    serialised = manifest.read_text(encoding="utf-8")
    assert "CREATE TABLE" not in serialised
    assert "seed.sql" not in serialised
    assert "endpoint" not in serialised.lower()
    assert "private" not in serialised.lower()
    loaded = load_local_control(
        manifest_path=manifest, root=root, trusted_key_id=key_id
    )
    assert loaded.branch_id == control.branch_id


def test_destroy_is_cross_process_idempotent_and_finalises_control(tmp_path: Path) -> None:
    root, _key, manifest, key_id, control = _create(tmp_path)
    branch = root / control.branch_id
    first = destroy_local_control(
        manifest_path=manifest, root=root, trusted_key_id=key_id
    )
    second = destroy_local_control(
        manifest_path=manifest, root=root, trusted_key_id=key_id
    )
    assert first["removed"] is True
    assert second["removed"] is False
    assert not branch.exists()
    assert manifest.is_file()
    result = verify_local_cleanup(
        manifest_path=manifest,
        root=root,
        trusted_key_id=key_id,
        finalise=True,
    )
    assert result["cleanup_verified"] is True
    assert result["finalised"] is True
    assert result["quarantine_pending"] == 0
    assert not manifest.exists()


def test_verify_refuses_to_finalise_a_live_branch(tmp_path: Path) -> None:
    root, _key, manifest, key_id, control = _create(tmp_path)
    with pytest.raises(CowControlError, match="cleanup is incomplete"):
        verify_local_cleanup(
            manifest_path=manifest,
            root=root,
            trusted_key_id=key_id,
            finalise=True,
        )
    assert (root / control.branch_id).is_dir()
    assert manifest.is_file()


def test_tampered_manifest_cannot_authorise_deletion(tmp_path: Path) -> None:
    root, _key, manifest, key_id, control = _create(tmp_path)
    document = json.loads(manifest.read_text(encoding="utf-8"))
    document["source_sha256"] = "sha256:" + "0" * 64
    manifest.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(CowControlError, match="signature"):
        destroy_local_control(
            manifest_path=manifest, root=root, trusted_key_id=key_id
        )
    assert (root / control.branch_id).is_dir()


def test_untrusted_signer_cannot_authorise_deletion(tmp_path: Path) -> None:
    root, _key, manifest, _key_id, control = _create(tmp_path)
    other_key = tmp_path / "other-key.pem"
    create_private_key(other_key)
    other_key_id = public_key_info(other_key)["key_id"]
    with pytest.raises(CowControlError, match="not trusted"):
        destroy_local_control(
            manifest_path=manifest, root=root, trusted_key_id=other_key_id
        )
    assert (root / control.branch_id).is_dir()


def test_manifest_is_bound_to_exact_provider_root(tmp_path: Path) -> None:
    root, _key, manifest, key_id, control = _create(tmp_path)
    wrong_root = tmp_path / "wrong-branches"
    wrong_root.mkdir()
    with pytest.raises(CowControlError, match="different branch root"):
        destroy_local_control(
            manifest_path=manifest, root=wrong_root, trusted_key_id=key_id
        )
    assert (root / control.branch_id).is_dir()


def test_expired_manifest_is_refused_for_ordinary_use(tmp_path: Path) -> None:
    root, key, manifest, key_id, control = _create(tmp_path)
    _resign(manifest, key, _expire)
    with pytest.raises(CowControlError, match="expired"):
        load_local_control(
            manifest_path=manifest, root=root, trusted_key_id=key_id
        )
    assert (root / control.branch_id).is_dir()


def test_expired_manifest_still_authorises_trusted_cleanup(tmp_path: Path) -> None:
    root, key, manifest, key_id, control = _create(tmp_path)
    _resign(manifest, key, _expire)
    result = destroy_local_control(
        manifest_path=manifest, root=root, trusted_key_id=key_id
    )
    assert result["removed"] is True
    assert not (root / control.branch_id).exists()
    verified = verify_local_cleanup(
        manifest_path=manifest,
        root=root,
        trusted_key_id=key_id,
        finalise=True,
    )
    assert verified["cleanup_verified"] is True
    assert not manifest.exists()


def test_expired_manifest_cleanup_still_requires_trust(tmp_path: Path) -> None:
    root, key, manifest, _key_id, control = _create(tmp_path)
    _resign(manifest, key, _expire)
    other_key = tmp_path / "other-key.pem"
    create_private_key(other_key)
    other_key_id = public_key_info(other_key)["key_id"]
    with pytest.raises(CowControlError, match="not trusted"):
        destroy_local_control(
            manifest_path=manifest, root=root, trusted_key_id=other_key_id
        )
    assert (root / control.branch_id).is_dir()


def test_future_manifest_cannot_authorise_deletion(tmp_path: Path) -> None:
    root, key, manifest, key_id, control = _create(tmp_path)

    def move_to_future(document: dict[str, Any]) -> None:
        created = datetime.now(UTC).replace(microsecond=0) + timedelta(hours=1)
        document["created_at"] = created.isoformat().replace("+00:00", "Z")
        document["expires_at"] = (created + timedelta(seconds=900)).isoformat().replace(
            "+00:00", "Z"
        )

    _resign(manifest, key, move_to_future)
    with pytest.raises(CowControlError, match="in the future"):
        destroy_local_control(
            manifest_path=manifest, root=root, trusted_key_id=key_id
        )
    assert (root / control.branch_id).is_dir()


def test_branch_path_replacement_fails_before_recursive_delete(tmp_path: Path) -> None:
    root, _key, manifest, key_id, control = _create(tmp_path)
    branch = root / control.branch_id
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep", encoding="utf-8")
    for child in branch.iterdir():
        child.unlink()
    branch.rmdir()
    try:
        branch.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("directory symlink creation is not supported")
    with pytest.raises(CowControlError, match="real provider-owned directory"):
        destroy_local_control(
            manifest_path=manifest, root=root, trusted_key_id=key_id
        )
    assert (outside / "keep.txt").read_text(encoding="utf-8") == "keep"


def test_creation_failure_removes_partial_branch(tmp_path: Path, monkeypatch) -> None:
    root, source_root, key, manifest, _key_id = _workspace(tmp_path)

    def fail_write(*_args: object, **_kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("oxidelift.shadow.cow_lifecycle.write_signed", fail_write)
    with pytest.raises(OSError, match="disk full"):
        create_local_control(
            root=root,
            source_root=source_root,
            source="database",
            ttl_seconds=900,
            manifest_path=manifest,
            signing_key=key,
        )
    assert list(root.iterdir()) == []
    assert not manifest.exists()


def test_quarantine_failure_is_retryable_and_cannot_be_finalised(
    tmp_path: Path, monkeypatch
) -> None:
    root, _key, manifest, key_id, control = _create(tmp_path)
    real_rmtree = cow_lifecycle.shutil.rmtree

    def fail_rmtree(_path: Path) -> None:
        raise OSError("denied")

    monkeypatch.setattr(cow_lifecycle.shutil, "rmtree", fail_rmtree)
    with pytest.raises(CowControlError) as error:
        destroy_local_control(
            manifest_path=manifest, root=root, trusted_key_id=key_id
        )
    assert error.value.code == "COW_CLEANUP_FAILED"
    quarantine_name = error.value.details["quarantine_name"]
    assert isinstance(quarantine_name, str)
    assert quarantine_name.startswith(
        f".oxidelift-removing-{control.branch_id}-"
    )
    quarantine = root / quarantine_name
    assert quarantine.is_dir()
    assert not (root / control.branch_id).exists()

    status = verify_local_cleanup(
        manifest_path=manifest,
        root=root,
        trusted_key_id=key_id,
    )
    assert status["cleanup_verified"] is False
    assert status["quarantine_pending"] == 1
    with pytest.raises(CowControlError, match="cleanup is incomplete"):
        verify_local_cleanup(
            manifest_path=manifest,
            root=root,
            trusted_key_id=key_id,
            finalise=True,
        )
    assert manifest.is_file()

    monkeypatch.setattr(cow_lifecycle.shutil, "rmtree", real_rmtree)
    retry = destroy_local_control(
        manifest_path=manifest,
        root=root,
        trusted_key_id=key_id,
    )
    assert retry["removed"] is True
    assert not quarantine.exists()
    final = verify_local_cleanup(
        manifest_path=manifest,
        root=root,
        trusted_key_id=key_id,
        finalise=True,
    )
    assert final["cleanup_verified"] is True
    assert not manifest.exists()


def test_legacy_unattributed_quarantine_blocks_cleanup_finalisation(
    tmp_path: Path,
) -> None:
    root, _key, manifest, key_id, control = _create(tmp_path)
    branch = root / control.branch_id
    legacy_quarantine = root / (".oxidelift-removing-" + "a" * 32)
    branch.rename(legacy_quarantine)

    with pytest.raises(CowControlError) as error:
        destroy_local_control(
            manifest_path=manifest, root=root, trusted_key_id=key_id
        )
    assert error.value.code == "COW_CLEANUP_FAILED"
    assert error.value.details["quarantine_name"] == legacy_quarantine.name
    with pytest.raises(CowControlError):
        verify_local_cleanup(
            manifest_path=manifest,
            root=root,
            trusted_key_id=key_id,
            finalise=True,
        )
    assert legacy_quarantine.is_dir()
    assert manifest.is_file()


def test_overlapping_roots_are_refused_before_creation(tmp_path: Path) -> None:
    source_root = tmp_path / "sources"
    source = source_root / "database"
    root = source / "branches"
    root.mkdir(parents=True)
    key = tmp_path / "key.pem"
    create_private_key(key)
    with pytest.raises(CowControlError, match="must not overlap"):
        create_local_control(
            root=root,
            source_root=source_root,
            source="database",
            ttl_seconds=900,
            manifest_path=tmp_path / "control.json",
            signing_key=key,
        )


def test_source_symlink_is_refused_without_copying_target(tmp_path: Path) -> None:
    root, source_root, key, manifest, _key_id = _workspace(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("private", encoding="utf-8")
    try:
        (source_root / "database" / "link").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not supported")
    with pytest.raises(ValueError, match="symlink"):
        create_local_control(
            root=root,
            source_root=source_root,
            source="database",
            ttl_seconds=900,
            manifest_path=manifest,
            signing_key=key,
        )
    assert list(root.iterdir()) == []
