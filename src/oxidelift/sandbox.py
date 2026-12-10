from __future__ import annotations

import os
import platform
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from oxidelift.errors import SandboxUnavailableError

SandboxMode = Literal["required", "auto", "disabled"]

# Fixed, non-secret alias exposed to the candidate for hosted copy-on-write
# replay. The host-side socket directory is bind-mounted here read-only; no
# hosted URI, host, port, database, role or credential may ever travel through
# this value. See docs/COW_LOCAL_PROXY.md.
CANDIDATE_PROXY_SOCKET_ALIAS = "/run/oxidelift-cow"


@dataclass(frozen=True, slots=True)
class SandboxDecision:
    requested: SandboxMode
    effective: str
    backend: str | None
    network_isolated: bool
    warning: str | None = None


def _bubblewrap_available() -> bool:
    executable = shutil.which("bwrap")
    if executable is None or platform.system() != "Linux":
        return False
    try:
        completed = subprocess.run(
            [
                executable,
                "--unshare-net",
                "--die-with-parent",
                "--ro-bind",
                "/",
                "/",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "/bin/true",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


def decide(mode: SandboxMode) -> SandboxDecision:
    if mode == "disabled":
        return SandboxDecision(mode, "disabled", None, False, "network isolation disabled")
    if _bubblewrap_available():
        return SandboxDecision(mode, "isolated", "bubblewrap", True)
    message = (
        "kernel-enforced network isolation is unavailable; install bubblewrap on Linux or run "
        "inside an ephemeral VM/container with networking disabled"
    )
    if mode == "required":
        raise SandboxUnavailableError(message)
    return SandboxDecision(mode, "unconfined", None, False, message)


def _resolve_command_executable(command: list[str]) -> list[str]:
    """Resolve PATH-based executables before entering a stripped sandbox environment."""
    if not command:
        raise ValueError("sandbox command must not be empty")
    executable = command[0]
    if os.path.isabs(executable) or os.sep in executable or (os.altsep and os.altsep in executable):
        return command
    resolved = shutil.which(executable)
    if resolved is None:
        raise SandboxUnavailableError("sandbox command executable is unavailable")
    return [resolved, *command[1:]]


def _bind_path(arguments: list[str], path: Path, *, writable: bool) -> None:
    """Expose a host path hidden by the sandbox's root overlay."""
    path = path.resolve()
    if path == Path("/"):
        return
    arguments.extend(["--bind" if writable else "--ro-bind", str(path), str(path)])


def _effective_posix_uid() -> int | None:
    """Return the current effective uid on POSIX hosts, or None elsewhere.

    ``os.geteuid`` is a POSIX-only symbol. Looking it up through ``getattr``
    keeps the typing contract uniform under strict mypy and on Windows.
    """
    getter = getattr(os, "geteuid", None)
    if getter is None:
        return None
    return int(getter())


def validate_proxy_socket_dir(socket_dir: Path) -> Path:
    """Refuse an unsafe host socket directory without echoing its path.

    Public because the coordinator-owned proxy backend applies the same
    check before it starts a proxy, so a single reviewed implementation
    governs both the sandbox bind and the proxy launch gate.
    """
    if not socket_dir.is_absolute():
        raise SandboxUnavailableError("proxy socket directory must be an absolute path")
    try:
        resolved = socket_dir.resolve(strict=True)
    except (OSError, RuntimeError) as error:
        raise SandboxUnavailableError("proxy socket directory is not accessible") from error
    try:
        info = resolved.lstat()
    except OSError as error:
        raise SandboxUnavailableError("proxy socket directory is not accessible") from error
    if not stat.S_ISDIR(info.st_mode):
        raise SandboxUnavailableError("proxy socket path is not a directory")
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise SandboxUnavailableError("proxy socket directory must be mode 0700")
    effective_uid = _effective_posix_uid()
    if effective_uid is None:
        raise SandboxUnavailableError(
            "coordinator-owned proxy socket bind requires a POSIX host"
        )
    if info.st_uid != effective_uid:
        raise SandboxUnavailableError(
            "proxy socket directory must be owned by the coordinator user"
        )
    return resolved


# Retained for callers that referenced the previous private name.
_validate_proxy_socket_dir = validate_proxy_socket_dir


def wrap(
    command: list[str],
    cwd: Path,
    decision: SandboxDecision,
    temporary_home: Path | None = None,
    *,
    proxy_socket_dir: Path | None = None,
) -> tuple[list[str], Path]:
    if decision.backend != "bubblewrap":
        return command, cwd
    executable = shutil.which("bwrap")
    if executable is None:
        raise SandboxUnavailableError("bubblewrap disappeared after capability detection")
    if temporary_home is None:
        raise ValueError("a temporary home is required for bubblewrap")
    resolved_command = _resolve_command_executable(command)
    resolved_cwd = cwd.resolve()
    resolved_home = temporary_home.resolve()
    resolved_socket_dir = (
        validate_proxy_socket_dir(proxy_socket_dir) if proxy_socket_dir is not None else None
    )
    wrapped = [
        executable,
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-pid",
        "--die-with-parent",
        "--new-session",
        "--ro-bind",
        "/",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",  # noqa: S108
    ]
    _bind_path(wrapped, resolved_cwd, writable=False)
    _bind_path(wrapped, resolved_home, writable=True)
    if resolved_socket_dir is not None:
        # --tmpfs /run hides the host's /run from the candidate so that only the
        # fixed alias directory is visible; the ro-bind then exposes only the
        # coordinator-owned private socket directory at the fixed alias.
        wrapped.extend(
            [
                "--tmpfs",
                "/run",
                "--ro-bind",
                str(resolved_socket_dir),
                CANDIDATE_PROXY_SOCKET_ALIAS,
            ]
        )
    wrapped.extend(
        [
            "--chdir",
            str(resolved_cwd),
            "--setenv",
            "HOME",
            str(resolved_home),
            "--setenv",
            "NO_PROXY",
            "*",
        ]
    )
    if resolved_socket_dir is not None:
        wrapped.extend(
            [
                "--setenv",
                "OXIDELIFT_COW_ENDPOINT",
                CANDIDATE_PROXY_SOCKET_ALIAS,
            ]
        )
    wrapped.extend(["--", *resolved_command])
    return wrapped, resolved_cwd


@contextmanager
def sandboxed_command(
    command: list[str],
    cwd: Path,
    decision: SandboxDecision,
    *,
    proxy_socket_dir: Path | None = None,
) -> Iterator[tuple[list[str], Path]]:
    if decision.backend != "bubblewrap":
        yield command, cwd
        return
    with tempfile.TemporaryDirectory(prefix="oxidelift-sandbox-home-") as home:
        yield wrap(
            command,
            cwd,
            decision,
            Path(home),
            proxy_socket_dir=proxy_socket_dir,
        )


def minimal_environment() -> dict[str, str]:
    allowed = {"PATH", "LANG", "LC_ALL", "SYSTEMROOT", "WINDIR"}
    environment = {key: value for key, value in os.environ.items() if key in allowed}
    environment.update(
        {
            "PYTHONHASHSEED": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
            "RUST_BACKTRACE": "0",
            "NO_PROXY": "*",
            "no_proxy": "*",
        }
    )
    return environment
