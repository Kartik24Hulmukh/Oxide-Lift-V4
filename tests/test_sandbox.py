from __future__ import annotations

from pathlib import Path

from oxidelift.sandbox import SandboxDecision, sandboxed_command


def test_bubblewrap_home_is_removed_after_command_scope(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setattr("oxidelift.sandbox.shutil.which", lambda _name: "/usr/bin/bwrap")
    decision = SandboxDecision("required", "isolated", "bubblewrap", True)
    with sandboxed_command(["program"], tmp_path, decision) as (command, _cwd):
        home_index = command.index("HOME") + 1
        home = Path(command[home_index])
        assert home.is_dir()
    assert not home.exists()
