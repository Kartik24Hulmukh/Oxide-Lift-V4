from __future__ import annotations

import os
import platform
from pathlib import Path

import pytest

from oxidelift.errors import SandboxUnavailableError
from oxidelift.sandbox import (
    CANDIDATE_PROXY_SOCKET_ALIAS,
    SandboxDecision,
    sandboxed_command,
)


def _fake_bwrap(name: str) -> str:
    return f"/usr/bin/{name}"


def _running_uid() -> int | None:
    """Effective uid on POSIX hosts, or None where os.geteuid is absent.

    Evaluated safely at module import so skip conditions do not raise on
    Windows, where os.geteuid does not exist.
    """
    getter = getattr(os, "geteuid", None)
    if getter is None:
        return None
    return int(getter())


_IS_LINUX = platform.system() == "Linux"
_RUNNING_UID = _running_uid()


def test_bubblewrap_home_is_removed_after_command_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("oxidelift.sandbox.shutil.which", _fake_bwrap)
    decision = SandboxDecision("required", "isolated", "bubblewrap", True)
    with sandboxed_command(["program"], tmp_path, decision) as (command, actual_cwd):
        home_index = command.index("HOME") + 1
        home = Path(command[home_index])
        separator = command.index("--")
        assert command[separator + 1] == "/usr/bin/program"
        assert command[command.index("--chdir") + 1] == str(tmp_path.resolve())
        assert command.count(str(tmp_path.resolve())) == 3
        assert actual_cwd == tmp_path.resolve()
        assert home.is_dir()
        # No proxy bind was requested, so the fixed alias must not appear.
        assert CANDIDATE_PROXY_SOCKET_ALIAS not in command
        # And OXIDELIFT_COW_ENDPOINT must not be set by the sandbox itself.
        assert "OXIDELIFT_COW_ENDPOINT" not in command
    assert not home.exists()


def test_bubblewrap_preserves_absolute_command_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("oxidelift.sandbox.shutil.which", lambda _name: "/usr/bin/bwrap")
    decision = SandboxDecision("required", "isolated", "bubblewrap", True)
    with sandboxed_command(["/opt/tool", "argument"], tmp_path, decision) as (command, _cwd):
        separator = command.index("--")
        assert command[separator + 1 :] == ["/opt/tool", "argument"]


@pytest.fixture
def private_socket_dir(tmp_path: Path) -> Path:
    socket_dir = tmp_path / "cow"
    socket_dir.mkdir(mode=0o700)
    # Enforce the mode even if a restrictive umask reduced it at creation time.
    socket_dir.chmod(0o700)
    return socket_dir


@pytest.mark.skipif(not _IS_LINUX, reason="proxy socket bind is Linux-only")
def test_proxy_socket_bind_exposes_only_the_fixed_alias(
    tmp_path: Path, private_socket_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("oxidelift.sandbox.shutil.which", _fake_bwrap)
    decision = SandboxDecision("required", "isolated", "bubblewrap", True)
    with sandboxed_command(
        ["/opt/tool"],
        tmp_path,
        decision,
        proxy_socket_dir=private_socket_dir,
    ) as (command, _cwd):
        # Network isolation is still enforced.
        assert "--unshare-net" in command
        assert "--unshare-ipc" in command
        assert "--unshare-pid" in command
        # /run on the host is hidden by a tmpfs before the socket bind so that
        # only the fixed alias directory becomes visible to candidate code.
        assert "/run" in command
        tmpfs_run_index = command.index("/run")
        assert command[tmpfs_run_index - 1] == "--tmpfs"
        # The read-only bind maps the private host directory to the fixed alias.
        alias_index = command.index(CANDIDATE_PROXY_SOCKET_ALIAS)
        assert command[alias_index - 2] == "--ro-bind"
        assert command[alias_index - 1] == str(private_socket_dir.resolve())
        # tmpfs /run must precede the ro-bind so the alias directory can be
        # created on the fresh tmpfs mount point.
        assert tmpfs_run_index < alias_index
        # OXIDELIFT_COW_ENDPOINT is pinned to the fixed alias, never the host
        # path or any hosted URI.
        env_key_index = command.index("OXIDELIFT_COW_ENDPOINT")
        assert command[env_key_index - 1] == "--setenv"
        assert command[env_key_index + 1] == CANDIDATE_PROXY_SOCKET_ALIAS
        # The host directory must not appear anywhere after the separator.
        separator = command.index("--")
        assert str(private_socket_dir.resolve()) not in command[separator + 1 :]


@pytest.mark.skipif(not _IS_LINUX, reason="proxy socket bind is Linux-only")
def test_proxy_socket_bind_refuses_non_absolute_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("oxidelift.sandbox.shutil.which", _fake_bwrap)
    decision = SandboxDecision("required", "isolated", "bubblewrap", True)
    with (
        pytest.raises(SandboxUnavailableError) as raised,
        sandboxed_command(
            ["/opt/tool"],
            tmp_path,
            decision,
            proxy_socket_dir=Path("relative/dir"),
        ),
    ):
        pass
    assert "relative/dir" not in str(raised.value)


@pytest.mark.skipif(not _IS_LINUX, reason="proxy socket bind is Linux-only")
def test_proxy_socket_bind_refuses_missing_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("oxidelift.sandbox.shutil.which", _fake_bwrap)
    decision = SandboxDecision("required", "isolated", "bubblewrap", True)
    missing = tmp_path / "does-not-exist"
    with (
        pytest.raises(SandboxUnavailableError) as raised,
        sandboxed_command(
            ["/opt/tool"],
            tmp_path,
            decision,
            proxy_socket_dir=missing,
        ),
    ):
        pass
    assert str(missing) not in str(raised.value)
    assert "does-not-exist" not in str(raised.value)


@pytest.mark.skipif(not _IS_LINUX, reason="proxy socket bind is Linux-only")
def test_proxy_socket_bind_refuses_non_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("oxidelift.sandbox.shutil.which", _fake_bwrap)
    decision = SandboxDecision("required", "isolated", "bubblewrap", True)
    regular_file = tmp_path / "not-a-dir"
    regular_file.write_text("")
    regular_file.chmod(0o600)
    with (
        pytest.raises(SandboxUnavailableError),
        sandboxed_command(
            ["/opt/tool"],
            tmp_path,
            decision,
            proxy_socket_dir=regular_file,
        ),
    ):
        pass


@pytest.mark.skipif(not _IS_LINUX, reason="proxy socket bind is Linux-only")
def test_proxy_socket_bind_refuses_permissive_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("oxidelift.sandbox.shutil.which", _fake_bwrap)
    decision = SandboxDecision("required", "isolated", "bubblewrap", True)
    permissive = tmp_path / "world"
    permissive.mkdir(mode=0o755)
    permissive.chmod(0o755)
    with (
        pytest.raises(SandboxUnavailableError),
        sandboxed_command(
            ["/opt/tool"],
            tmp_path,
            decision,
            proxy_socket_dir=permissive,
        ),
    ):
        pass


@pytest.mark.skipif(
    not _IS_LINUX or _RUNNING_UID != 0,
    reason="foreign-ownership refusal needs root to construct a counterexample",
)
def test_proxy_socket_bind_refuses_foreign_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("oxidelift.sandbox.shutil.which", _fake_bwrap)
    decision = SandboxDecision("required", "isolated", "bubblewrap", True)
    foreign = tmp_path / "foreign"
    foreign.mkdir(mode=0o700)
    foreign.chmod(0o700)
    os.chown(foreign, 65534, 65534)  # nobody
    with (
        pytest.raises(SandboxUnavailableError),
        sandboxed_command(
            ["/opt/tool"],
            tmp_path,
            decision,
            proxy_socket_dir=foreign,
        ),
    ):
        pass


def test_proxy_socket_bind_is_ignored_when_sandbox_disabled(
    tmp_path: Path, private_socket_dir: Path
) -> None:
    # When no sandbox backend is active the command must pass through unchanged,
    # exactly as it did before this parameter existed.
    decision = SandboxDecision("disabled", "disabled", None, False)
    with sandboxed_command(
        ["python", "-c", "print(1)"],
        tmp_path,
        decision,
        proxy_socket_dir=private_socket_dir,
    ) as (command, cwd):
        assert command == ["python", "-c", "print(1)"]
        assert cwd == tmp_path
