"""Linux-only process lifecycle for the coordinator-owned PostgreSQL proxy.

The launch gate authenticates an executable and stores its identity in an
in-memory lease. This module reopens, rehashes and launches that exact inode via
``/proc/self/fd`` so pathname substitution cannot cross the launch boundary.
"""

from __future__ import annotations

import hashlib
import hmac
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
from oxidelift.shadow.proxy_backend import ExecutableCapability, ProxyLease

_PROXY_STARTUP_TIMEOUT_SECONDS: Final = 15.0
_PROXY_SHUTDOWN_GRACE_SECONDS: Final = 5.0
_MAX_CONFIG_BYTES: Final = 64 * 1024
_SOCKET_PORT: Final = 6432

MemfdCreate = Callable[[str, int], int]
KillProcessGroup = Callable[[int, int], None]
FcntlCall = Callable[[int, int, int], object]


class ProxyProcess(Protocol):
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
    """Retryable in-memory capability for one live proxy process."""

    socket_dir: Path
    socket_path: Path
    process: ProxyProcess
    started_monotonic: float
    _config_fd: int | None = None
    _process_stopped: bool = False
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

    def _release_config_fd(self) -> None:
        descriptor = self._config_fd
        if descriptor is not None:
            os.close(descriptor)
            self._config_fd = None


class LocalProxyLifecycle:
    """Start, check and stop one Linux proxy authorised by a ``ProxyLease``."""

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
        if not config or len(config) > _MAX_CONFIG_BYTES or b"\x00" in config:
            raise ConfigurationError("proxy configuration is empty, malformed, or too large")

        memfd_create = _memfd_create()
        if memfd_create is None:
            raise SandboxUnavailableError(
                "anonymous memory-backed proxy configuration is unavailable"
            )

        config_fd: int | None = None
        executable_fd: int | None = None
        process: ProxyProcess | None = None
        socket_path = socket_dir / f".s.PGSQL.{_SOCKET_PORT}"
        factory = process_factory if process_factory is not None else _popen
        try:
            _remove_socket(socket_path)
            executable_fd = _open_approved_executable(lease.executable)
            config_fd = memfd_create("oxidelift-proxy", _memfd_flags())
            _write_all(config_fd, config)
            _seal_memfd(config_fd)
            os.lseek(config_fd, 0, os.SEEK_SET)
            process = factory(
                [f"/proc/self/fd/{executable_fd}", "-q", f"/proc/self/fd/{config_fd}"],
                cwd=socket_dir,
                env=_minimal_environment(os.environ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                pass_fds=(executable_fd, config_fd),
                start_new_session=True,
            )
            os.close(executable_fd)
            executable_fd = None
            running = RunningProxy(
                socket_dir=socket_dir,
                socket_path=socket_path,
                process=process,
                started_monotonic=time.monotonic(),
                _config_fd=config_fd,
            )
            config_fd = None
            return running
        except BaseException as original_error:
            errors: list[BaseException] = []
            if process is not None:
                try:
                    _terminate_process(process)
                except BaseException as error:
                    errors.append(error)
            for descriptor in (executable_fd, config_fd):
                if descriptor is not None:
                    try:
                        os.close(descriptor)
                    except BaseException as error:
                        errors.append(error)
            try:
                _remove_socket(socket_path)
            except BaseException as error:
                errors.append(error)
            if errors:
                raise SandboxUnavailableError(
                    "local proxy partial-start cleanup failed"
                ) from errors[0]
            raise original_error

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

        deadline = time.monotonic() + timeout_seconds
        try:
            while time.monotonic() < deadline:
                if running.process.poll() is not None:
                    raise SandboxUnavailableError("local proxy exited before readiness")
                if running.socket_path.exists():
                    _require_private_socket(running.socket_path, running.socket_dir)
                    return
                time.sleep(0.01)
            raise SandboxUnavailableError("local proxy readiness timed out")
        finally:
            running._release_config_fd()

    def stop(self, running: RunningProxy) -> None:
        if running.closed:
            return

        errors: list[BaseException] = []
        if not running._process_stopped:
            try:
                _terminate_process(running.process)
                running._process_stopped = True
            except BaseException as error:
                errors.append(error)
        try:
            running._release_config_fd()
        except BaseException as error:
            errors.append(error)
        if not running._socket_removed:
            try:
                _remove_socket(running.socket_path)
                running._socket_removed = True
            except BaseException as error:
                errors.append(error)

        running._closed = (
            running._process_stopped
            and running._config_fd is None
            and running._socket_removed
        )
        if errors or not running._closed:
            cause = errors[0] if errors else None
            raise SandboxUnavailableError("local proxy cleanup failed") from cause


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
    return candidate if callable(candidate) else None


def _memfd_flags() -> int:
    cloexec = int(getattr(os, "MFD_CLOEXEC", 0x0001))
    allow_sealing = int(getattr(os, "MFD_ALLOW_SEALING", 0x0002))
    return cloexec | allow_sealing


def _seal_memfd(descriptor: int) -> None:
    try:
        module = importlib.import_module("fcntl")
        raw_fcntl = getattr(module, "fcntl")
        add_seals = int(getattr(module, "F_ADD_SEALS"))
        seals = (
            int(getattr(module, "F_SEAL_SEAL"))
            | int(getattr(module, "F_SEAL_SHRINK"))
            | int(getattr(module, "F_SEAL_GROW"))
            | int(getattr(module, "F_SEAL_WRITE"))
        )
    except (AttributeError, ImportError, TypeError, ValueError) as error:
        raise SandboxUnavailableError("proxy configuration sealing is unavailable") from error
    if not callable(raw_fcntl):
        raise SandboxUnavailableError("proxy configuration sealing is unavailable")
    fcntl_call = cast(FcntlCall, raw_fcntl)
    try:
        fcntl_call(descriptor, add_seals, seals)
    except OSError as error:
        raise SandboxUnavailableError("proxy configuration sealing failed") from error


def _open_approved_executable(capability: ExecutableCapability) -> int:
    try:
        descriptor = os.open(
            capability.path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as error:
        raise SandboxUnavailableError("approved proxy executable is unavailable") from error

    try:
        observed = os.fstat(descriptor)
        if not stat.S_ISREG(observed.st_mode) or observed.st_mode & 0o111 == 0:
            raise SandboxUnavailableError("approved proxy executable is unsafe")
        if (
            observed.st_dev != capability.device
            or observed.st_ino != capability.inode
            or observed.st_size != capability.size
            or observed.st_mode != capability.mode
        ):
            raise SandboxUnavailableError("approved proxy executable identity changed")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        if not hmac.compare_digest(digest.hexdigest(), capability.sha256):
            raise SandboxUnavailableError("approved proxy executable digest changed")
        os.lseek(descriptor, 0, os.SEEK_SET)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _killpg() -> KillProcessGroup | None:
    candidate = getattr(os, "killpg", None)
    return candidate if callable(candidate) else None


def _sigterm() -> int:
    return int(getattr(signal, "SIGTERM", 15))


def _sigkill() -> int:
    return int(getattr(signal, "SIGKILL", 9))


def _minimal_environment(source: Mapping[str, str]) -> dict[str, str]:
    safe: dict[str, str] = {}
    for name in ("PATH", "LANG", "LC_ALL", "TZ"):
        value = source.get(name)
        if value:
            safe[name] = value
    return safe


def _write_all(descriptor: int, content: bytes) -> None:
    view = memoryview(content)
    written = 0
    while written < len(view):
        count = os.write(descriptor, view[written:])
        if count <= 0:
            raise SandboxUnavailableError("could not write anonymous proxy configuration")
        written += count


def _require_private_socket(path: Path, socket_dir: Path) -> None:
    parent = validate_proxy_socket_dir(socket_dir)
    path_stat = path.lstat()
    if not stat.S_ISSOCK(path_stat.st_mode):
        raise SandboxUnavailableError("local proxy endpoint is not a Unix socket")
    if stat.S_IMODE(path_stat.st_mode) & 0o077:
        raise SandboxUnavailableError("local proxy endpoint permissions are unsafe")
    if path.parent.resolve(strict=True) != parent:
        raise SandboxUnavailableError("local proxy endpoint escaped its directory")


def _remove_socket(path: Path) -> None:
    try:
        path_stat = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(path_stat.st_mode):
        raise SandboxUnavailableError("local proxy endpoint is not a Unix socket")
    path.unlink()


def _terminate_process(process: ProxyProcess) -> None:
    if process.poll() is not None:
        process.wait(timeout=0)
        return
    killpg = _killpg()
    if killpg is None:
        raise SandboxUnavailableError("process-group termination is unavailable")
    killpg(process.pid, _sigterm())
    try:
        process.wait(timeout=_PROXY_SHUTDOWN_GRACE_SECONDS)
        return
    except subprocess.TimeoutExpired:
        killpg(process.pid, _sigkill())
    try:
        process.wait(timeout=_PROXY_SHUTDOWN_GRACE_SECONDS)
    except subprocess.TimeoutExpired as error:
        raise SandboxUnavailableError("local proxy process did not terminate") from error
