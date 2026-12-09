from __future__ import annotations

import json
from pathlib import Path

from oxidelift import cli
from oxidelift.signing import create_private_key, public_key_info


def test_shadow_cow_cli_create_destroy_and_verify(tmp_path: Path, capsys) -> None:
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

    assert (
        cli.main(
            [
                "shadow",
                "cow",
                "create",
                "--root",
                str(root),
                "--source-root",
                str(source_root),
                "--source",
                "database",
                "--ttl-seconds",
                "900",
                "--manifest",
                str(manifest),
                "--signing-key",
                str(key),
            ]
        )
        == 0
    )
    create_output = json.loads(capsys.readouterr().out)
    assert create_output["ok"] is True
    assert create_output["provider"] == "local"
    document = json.loads(manifest.read_text(encoding="utf-8"))
    branch_id = document["branch_id"]
    assert (root / branch_id / "seed.sql").is_file()

    assert (
        cli.main(
            [
                "shadow",
                "cow",
                "destroy",
                "--root",
                str(root),
                "--manifest",
                str(manifest),
                "--trusted-key-id",
                key_id,
            ]
        )
        == 0
    )
    destroy_output = json.loads(capsys.readouterr().out)
    assert destroy_output["ok"] is True
    assert destroy_output["cleanup_verified"] is True
    assert not (root / branch_id).exists()
    assert manifest.is_file()

    assert (
        cli.main(
            [
                "shadow",
                "cow",
                "verify-cleanup",
                "--root",
                str(root),
                "--manifest",
                str(manifest),
                "--trusted-key-id",
                key_id,
                "--finalise",
            ]
        )
        == 0
    )
    verify_output = json.loads(capsys.readouterr().out)
    assert verify_output["ok"] is True
    assert verify_output["finalised"] is True
    assert not manifest.exists()
