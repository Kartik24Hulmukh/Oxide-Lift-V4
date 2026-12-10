"""Linux-only lifecycle for one coordinator-owned PostgreSQL proxy.

The lifecycle consumes an executable capability produced by the launch gate,
revalidates its filesystem identity and copies its approved bytes into a sealed
executable memfd before launch. Configuration uses a separate sealed memfd.
Every cleanup stage is attempted and remains retryable until all resources are
gone. No hosted connection material is persisted or returned to candidate code.
"""

from __future__ import annotations

import hashlib
import importlib
import os
import platform
import signal
import stat
import subprocess
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol, cast

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS, validate_proxy_socket_dir
from oxidelift.shadow.proxy_backend import ProxyExecutableCapability, ProxyLease

_PROXY_STARTUP_TIMEOUT_SECONDS: Final = 15.0
_PROXY_SHUTDOWN_GRACE_SECONDS: Final = 5.0
_MAX_CONFIG_BYTES: Final = 64 * 1024
_MAX_EXECUTABLE_BYTES: Final = 64 * 1024 * 1024
_SOCKET_PORT: Final = 6432
_BAD_CONFIG: Final = "proxy configuration is empty, malformed, or too large"
_SAFE_ENVIRONMENT_NAMES: Final = ("PATH", "LANG", "LC_ALL", "TZ")

MemfdCreate = Callable[[str, int], int]
KillProcessGroup = Callable[[int, int], None]
FileModeSetter = Callable[[int, int], None]


class ProxyProcess(Protocol):
    """Subprocess surface needed by the lifecycle and deterministic tests."""

    @property
    def pid(self) -> int: ...

    def poll(self) -> int | None: ...

    def wait(self, timeout: float | None = None) -> int: ...


class ProcessFactory(Protocol):
    def __call__(
        self,
        args: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        stdin: int,
        stdout: int,
        stderr: int,
        close_fds: bool,
        pass_fds: Sequence[int],
        start_new_session: bool,
    ) -> ProxyProcess: ...


@dataclass(slots=True)
class RunningProxy:
    """In-memory ownership record for one live or partially cleaned proxy."""

    socket_dir: Path
    socket_path: Path
    process: ProxyProcess | None
    started_monotonic: float
    _config_fd: int | None = None
    _executable_fd: int | None = None
    _socket_removed: bool = False
    _closed: bool = False

    @property
    def candidate_socket_dir(self) -> Path:
        return self.socket_dir

    @property
    def candidate_environment(self) -> dict[str, str]:
        return {"OXIDELIFT_COW_ENDPOINT": CANDIDATE_PROXY_SOCKET_ALIAS}

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def configuration_descriptor_open(self) -> bool:
        return self._config_fd is not None

    @property
    def executable_descriptor_open(self) -> bool:
        return self._executable_fd is not None


class LocalProxyLifecycle:
    """Start, check and stop one Linux proxy validated by the launch gate."""

    def start_and_wait(
        self,
        lease: ProxyLease,
        config: bytes,
        *,
        process_factory: ProcessFactory | None = None,
        timeout_seconds: float = _PROXY_STARTUP_TIMEOUT_SECONDS,
    ) -> RunningProxy:
        running = self.start(lease, config, process_factory=process_factory)
        try:
            self.wait_ready(running, timeout_seconds=timeout_seconds)
        except BaseException:
            try:
                self.stop(running)
            except (ConfigurationError, SandboxUnavailableError) as cleanup_error:
                raise SandboxUnavailableError(
                    "local proxy startup cleanup failed"
                ) from cleanup_error
            raise
        return running

    @contextmanager
    def running(
        self,
        lease: ProxyLease,
        config: bytes,
        *,
        process_factory: ProcessFactory | None = None,
        timeout_seconds: float = _PROXY_STARTUP_TIMEOUT_SECONDS,
    ) -> Iterator[RunningProxy]:
        running = self.start_and_wait(
            lease,
            config,
            process_factory=process_factory,
            timeout_seconds=timeout_seconds,
        )
        try:
            yield running
        finally:
            self.stop(running)

    def start(
        self,
        lease: ProxyLease,
        config: bytes,
        *,
        process_factory: ProcessFactory | None = None,
    ) -> RunningProxy:
        _require_linux()
        socket_dir = validate_proxy_socket_dir(lease.socket_dir)
        if lease.executable is None:
            raise SandboxUnavailableError("proxy lease is missing executable capability")
        if not config or len(config) > _MAX_CONFIG_BYTES or b"\x00" in config:
            raise ConfigurationError(_BAD_CONFIG)

        memfd_create = _memfd_create()
        if memfd_create is None:
            raise SandboxUnavailableError(
                "anonymous memory-backed proxy configuration is unavailable"
            )

        socket_path = socket_dir / f".s.PGSQL.{_SOCKET_PORT}"
        factory = process_factory if process_factory is not None else _popen
        running = RunningProxy(
            socket_dir=socket_dir,
            socket_path=socket_path,
            process=None,
            started_monotonic=time.monotonic(),
        )
        try:
            _remove_socket(socket_path)
            running._socket_removed = True
            running._executable_fd = _sealed_executable_fd(lease.executable, memfd_create)
            running._config_fd = _sealed_config_fd(memfd_create, config)
            running.process = factory(
                [
                    f"/proc/self/fd/{running._executable_fd}",
                    "-q",
                    f"/proc/self/fd/{running._config_fd}",
                ],
                cwd=socket_dir,
                env=_minimal_environment(os.environ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                pass_fds=(running._executable_fd, running._config_fd),
                start_new_session=True,
            )
            return running
        except BaseException:
            try:
                self.stop(running)
            except (ConfigurationError, SandboxUnavailableError) as cleanup_error:
                raise SandboxUnavailableError(
                    "local proxy startup cleanup failed"
                ) from cleanup_error
            raise

    def wait_ready(
        self,
        running: RunningProxy,
        *,
        timeout_seconds: float = _PROXY_STARTUP_TIMEOUT_SECONDS,
    ) -> None:
        if running.closed:
            raise SandboxUnavailableError("local proxy lifecycle is already closed")
        if timeout_seconds <= 0 or timeout_seconds > _PROXY_STARTUP_TIMEOUT_SECONDS:
            raise ConfigurationError("proxy startup timeout is outside the allowed range")
        process = running.process
        if process is None:
            raise SandboxUnavailableError("local proxy process is unavailable")

        deadline = time.monotonic() + timeout_seconds
        try:
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise SandboxUnavailableError("local proxy exited before readiness")
                if running.socket_path.exists():
                    _require_private_socket(running.socket_path, running.socket_dir)
                    return
                time.sleep(0.01)
            raise SandboxUnavailableError("local proxy readiness timed out")
        finally:
            _close_config(running)

    def stop(self, running: RunningProxy) -> None:
        if running.closed:
            return
        errors: list[Exception] = []

        process = running.process
        if process is not None:
            try:
                _terminate_process(process)
            except Exception as error:
                errors.append(error)
            finally:
                running.process = None

        try:
            _close_config(running)
        except Exception as error:
            errors.append(error)
        try:
            _close_executable(running)
        except Exception as error:
            errors.append(error)
        try:
            _remove_socket(running.socket_path)
            running._socket_removed = True
        except Exception as error:
            errors.append(error)

        running._closed = True
        if errors:
            raise SandboxUnavailableError(
                f"local proxy cleanup failed in {len(errors)} bounded stage(s)"
            ) from errors[0]


def _popen(
    args: Sequence[str],
    *,
    cwd: Path,
    env: Mapping[str, str],
    stdin: int,
    stdout: int,
    stderr: int,
    close_fds: bool,
    pass_fds: Sequence[int],
    start_new_session: bool,
) -> ProxyProcess:
    return subprocess.Popen(
        args,
        cwd=cwd,
        env=env,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        close_fds=close_fds,
        pass_fds=pass_fds,
        start_new_session=start_new_session,
    )


def _require_linux() -> None:
    if platform.system() != "Linux":
        raise SandboxUnavailableError("local proxy process lifecycle requires Linux")


def _memfd_create() -> MemfdCreate | None:
    candidate = getattr(os, "memfd_create", None)
    return cast(MemfdCreate, candidate) if callable(candidate) else None


def _killpg() -> KillProcessGroup | None:
    candidate = getattr(os, "killpg", None)
    return cast(KillProcessGroup, candidate) if callable(candidate) else None


def _fchmod() -> FileModeSetter | None:
    candidate = getattr(os, "fchmod", None)
    return cast(FileModeSetter, candidate) if callable(candidate) else None


def _sigterm() -> int:
    return int(getattr(signal, "SIGTERM", 15))


def _sigkill() -> int:
    return int(getattr(signal, "SIGKILL", 9))


def _minimal_environment(source: Mapping[str, str]) -> dict[str, str]:
    safe: dict[str, str] = {}
    for name in _SAFE_ENVIRONMENT_NAMES:
        value = source.get(name)
        if value:
            safe[name] = value
    return safe


def _seal_descriptor(descriptor: int) -> None:
    module = importlib.import_module("fcntl")
    fcntl_call = getattr(module, "fcntl", None)
    if not callable(fcntl_call):
        raise SandboxUnavailableError("Linux descriptor sealing is unavailable")
    seals = (
        int(getattr(module, "F_SEAL_SEAL", 0x0001))
        | int(getattr(module, "F_SEAL_SHRINK", 0x0002))
        | int(getattr(module, "F_SEAL_GROW", 0x0004))
        | int(getattr(module, "F_SEAL_WRITE", 0x0008))
    )
    add_seals = int(getattr(module, "F_ADD_SEALS", 1033))
    get_seals = int(getattr(module, "F_GET_SEALS", 1034))
    fcntl_call(descriptor, add_seals, seals)
    effective = int(fcntl_call(descriptor, get_seals))
    if effective & seals != seals:
        raise SandboxUnavailableError("anonymous proxy descriptor could not be sealed")


def _new_memfd(memfd_create: MemfdCreate, name: str) -> int:
    allow_sealing = int(getattr(os, "MFD_ALLOW_SEALING", 0x0002))
    return memfd_create(name, allow_sealing)


def _sealed_config_fd(memfd_create: MemfdCreate, config: bytes) -> int:
    descriptor = _new_memfd(memfd_create, "oxidelift-proxy-config")
    try:
        _write_all(descriptor, config)
        os.lseek(descriptor, 0, os.SEEK_SET)
        _seal_descriptor(descriptor)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _sealed_executable_fd(
    capability: ProxyExecutableCapability, memfd_create: MemfdCreate
) -> int:
    set_mode = _fchmod()
    if set_mode is None:
        raise SandboxUnavailableError("executable descriptor mode control is unavailable")
    try:
        source = os.open(
            capability.canonical_path,
            os.O_RDONLY | int(getattr(os, "O_NOFOLLOW", 0)),
        )
    except OSError as error:
        raise SandboxUnavailableError("approved proxy executable is unsafe") from error
    destination: int | None = None
    try:
        before = os.fstat(source)
        if not stat.S_ISREG(before.st_mode) or not before.st_mode & 0o111:
            raise SandboxUnavailableError("approved proxy executable is unsafe")
        if _digest_descriptor(source) != capability.sha256:
            raise SandboxUnavailableError("approved proxy executable bytes changed")
        if (
            before.st_dev != capability.device
            or before.st_ino != capability.inode
            or before.st_size != capability.size
            or before.st_mode != capability.mode
        ):
            raise SandboxUnavailableError("approved proxy executable identity changed")
        destination = _new_memfd(memfd_create, "oxidelift-proxy-executable")
        _copy_bounded(source, destination)
        set_mode(destination, 0o500)
        os.lseek(destination, 0, os.SEEK_SET)
        _seal_descriptor(destination)
        return destination
    except BaseException:
        if destination is not None:
            os.close(destination)
        raise
    finally:
        os.close(source)


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    offset = 0
    while offset < len(view):
        offset += os.write(descriptor, view[offset:])


def _copy_bounded(source: int, destination: int) -> None:
    os.lseek(source, 0, os.SEEK_SET)
    copied = 0
    while True:
        chunk = os.read(source, min(1024 * 1024, _MAX_EXECUTABLE_BYTES - copied + 1))
        if not chunk:
            break
        copied += len(chunk)
        if copied > _MAX_EXECUTABLE_BYTES:
            raise SandboxUnavailableError("approved proxy executable size is unsafe")
        _write_all(destination, chunk)
    os.lseek(source, 0, os.SEEK_SET)


def _digest_descriptor(descriptor: int) -> str:
    hasher = hashlib.sha256()
    os.lseek(descriptor, 0, os.SEEK_SET)
    remaining = _MAX_EXECUTABLE_BYTES + 1
    while remaining > 0:
        chunk = os.read(descriptor, min(1024 * 1024, remaining))
        if not chunk:
            break
        hasher.update(chunk)
        remaining -= len(chunk)
    if remaining <= 0 and os.read(descriptor, 1):
        raise SandboxUnavailableError("approved proxy executable size is unsafe")
    os.lseek(descriptor, 0, os.SEEK_SET)
    return hasher.hexdigest()


def _close_config(running: RunningProxy) -> None:
    descriptor = running._config_fd
    if descriptor is not None:
        running._config_fd = None
        os.close(descriptor)


def _close_executable(running: RunningProxy) -> None:
    descriptor = running._executable_fd
    if descriptor is not None:
        running._executable_fd = None
        os.close(descriptor)


def _terminate_process(process: ProxyProcess) -> None:
    if process.poll() is None:
        killpg = _killpg()
        if killpg is not None:
            killpg(process.pid, _sigterm())
        try:
            process.wait(timeout=_PROXY_SHUTDOWN_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            if killpg is not None:
                killpg(process.pid, _sigkill())
            try:
                process.wait(timeout=_PROXY_SHUTDOWN_GRACE_SECONDS)
            except subprocess.TimeoutExpired as error:
                raise SandboxUnavailableError(
                    "local proxy process did not terminate after SIGKILL"
                ) from error
    else:
        process.wait(timeout=0)


def _remove_socket(path: Path) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(metadata.st_mode):
        raise SandboxUnavailableError("local proxy endpoint is not a private socket")
    path.unlink()


def _require_private_socket(path: Path, socket_dir: Path) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError as error:
        raise SandboxUnavailableError("local proxy socket disappeared") from error
    if not stat.S_ISSOCK(metadata.st_mode):
        raise SandboxUnavailableError("local proxy endpoint is not a private socket")
    if metadata.st_mode & 0o077:
        raise SandboxUnavailableError("local proxy socket permissions are too broad")
    if path.parent.resolve(strict=True) != socket_dir.resolve(strict=True):
        raise SandboxUnavailableError("local proxy socket escaped its runtime directory")
