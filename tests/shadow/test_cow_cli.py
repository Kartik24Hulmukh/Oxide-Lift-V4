from __future__ import annotations

import json
from pathlib import Path

import pytest

from oxidelift import cli
from oxidelift.shadow import cow
from oxidelift.util import canonical_json


def _create_branch(source: Path, root: Path, metadata: Path) -> int:
    return cli.main(
        [
            "shadow",
            "cow",
            "create",
            "--provider",
            "local",
            "--source",
            str(source),
            "--root",
            str(root),
            "--ttl-seconds",
            "900",
            "--output",
            str(metadata),
        ]
    )


def test_cow_cli_create_emits_canonical_digest_metadata(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "seed.sql").write_text("local fixture only\n", encoding="utf-8")
    root = tmp_path / "branches"
    metadata_path = tmp_path / "branch.json"

    assert _create_branch(source, root, metadata_path) == 0
    result = json.loads(capsys.readouterr().out)
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))

    assert result["ok"] is True
    assert result["branch"] == metadata
    assert metadata_path.read_text(encoding="utf-8") == canonical_json(metadata) + "\n"
    assert metadata["provider"] == "local"
    assert metadata["$schema"] == "https://oxidelift.dev/schemas/shadow-cow-branch/v1"
    assert metadata["endpoint"] == str(root.resolve() / metadata["branch_id"])
    assert metadata["source_sha256"].startswith("sha256:")
    assert metadata["root_sha256"].startswith("sha256:")
    assert "local fixture only" not in metadata_path.read_text(encoding="utf-8")


def test_cow_cli_destroy_and_verify_cleanup(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    (source / "seed.sql").write_text("CREATE TABLE sample;\n", encoding="utf-8")
    root = tmp_path / "branches"
    metadata_path = tmp_path / "branch.json"

    assert _create_branch(source, root, metadata_path) == 0
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    branch_path = Path(metadata["endpoint"])
    capsys.readouterr()

    assert (
        cli.main(
            [
                "shadow",
                "cow",
                "verify-cleanup",
                "--provider",
                "local",
                "--branch",
                str(metadata_path),
            ]
        )
        == 5
    )
    assert json.loads(capsys.readouterr().out)["clean"] is False

    assert (
        cli.main(
            [
                "shadow",
                "cow",
                "destroy",
                "--provider",
                "local",
                "--branch",
                str(metadata_path),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["destroyed"] is True
    assert not branch_path.exists()

    assert (
        cli.main(
            [
                "shadow",
                "cow",
                "verify-cleanup",
                "--provider",
                "local",
                "--branch",
                str(metadata_path),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["clean"] is True


def test_cow_cli_reports_cleanup_failure_and_preserves_branch(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    root = tmp_path / "branches"
    metadata_path = tmp_path / "branch.json"
    assert _create_branch(source, root, metadata_path) == 0
    capsys.readouterr()
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    branch_path = Path(metadata["endpoint"])

    def fail_remove(path: Path) -> None:
        raise OSError("permission denied")

    monkeypatch.setattr(cow.shutil, "rmtree", fail_remove)
    assert (
        cli.main(
            [
                "shadow",
                "cow",
                "destroy",
                "--provider",
                "local",
                "--branch",
                str(metadata_path),
            ]
        )
        == 5
    )
    assert json.loads(capsys.readouterr().err)["code"] == "COW_CLEANUP_FAILED"
    assert branch_path.is_dir()


def test_cow_cli_cleans_branch_when_metadata_cannot_be_written(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    root = tmp_path / "branches"
    output_directory = tmp_path / "metadata-directory"
    output_directory.mkdir()

    assert _create_branch(source, root, output_directory) == 2
    assert json.loads(capsys.readouterr().err)["code"] == "COW_CREATE_FAILED"
    assert list(root.iterdir()) == []


def test_cow_cli_rejects_tampered_endpoint_before_destroy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "source"
    source.mkdir()
    root = tmp_path / "branches"
    metadata_path = tmp_path / "branch.json"
    assert _create_branch(source, root, metadata_path) == 0
    capsys.readouterr()
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["endpoint"] = str(tmp_path / "outside" / metadata["branch_id"])
    metadata_path.write_text(canonical_json(metadata), encoding="utf-8")

    assert (
        cli.main(
            [
                "shadow",
                "cow",
                "destroy",
                "--provider",
                "local",
                "--branch",
                str(metadata_path),
            ]
        )
        == 2
    )
    assert json.loads(capsys.readouterr().err)["code"] == "INVALID_COW_BRANCH"
    assert Path(metadata["root"], metadata["branch_id"]).is_dir()
