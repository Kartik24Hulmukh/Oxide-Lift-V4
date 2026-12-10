"""Linux-only lifecycle for one coordinator-owned PostgreSQL proxy.

The lifecycle consumes an executable capability produced by the launch gate,
revalidates its filesystem identity and copies its approved bytes into a sealed
executable memfd before launch. Configuration uses a separate sealed memfd.
Runtime-directory and ready-socket identities remain bound through teardown.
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
FileIdentity = tuple[int, int]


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
    socket_dir: Path
    socket_path: Path
    process: ProxyProcess
    started_monotonic: float
    _runtime_identity: FileIdentity | None = None
    _socket_identity: FileIdentity | None = None
    _config_fd: int | None = None
    _executable_fd: int | None = None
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

    @property
    def executable_descriptor_open(self) -> bool:
        return self._executable_fd is not None

    def _release_config_fd(self) -> None:
        descriptor = self._config_fd
        if descriptor is None:
            return
        os.close(descriptor)
        self._config_fd = None

    def _release_executable_fd(self) -> None:
        descriptor = self._executable_fd
        if descriptor is None:
            return
        os.close(descriptor)
        self._executable_fd = None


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
        runtime_identity = _path_identity(socket_dir, require_directory=True)
        capability = lease.executable
        if capability is None:
            raise SandboxUnavailableError("proxy lease has no approved executable capability")
        if not config or len(config) > _MAX_CONFIG_BYTES or b"\x00" in config:
            raise ConfigurationError(_BAD_CONFIG)

        memfd_create = _memfd_create()
        if memfd_create is None:
            raise SandboxUnavailableError(
                "anonymous memory-backed proxy descriptors are unavailable"
            )

        source_fd: int | None = None
        config_fd: int | None = None
        executable_fd: int | None = None
        process: ProxyProcess | None = None
        socket_path = socket_dir / f".s.PGSQL.{_SOCKET_PORT}"
        factory = process_factory if process_factory is not None else _popen
        try:
            _remove_socket(socket_path, socket_dir, runtime_identity)
            source_fd = _open_and_verify_capability(capability)
            executable_fd = _sealed_executable_fd(memfd_create, source_fd)
            config_fd = _sealed_config_fd(memfd_create, config)
            os.close(source_fd)
            source_fd = None
            _require_runtime_identity(socket_dir, runtime_identity)
            process = factory(
                [
                    f"/proc/self/fd/{executable_fd}",
                    "-q",
                    f"/proc/self/fd/{config_fd}",
                ],
                cwd=socket_dir,
                env=_minimal_environment(os.environ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                pass_fds=(config_fd, executable_fd),
                start_new_session=True,
            )
            running = RunningProxy(
                socket_dir=socket_dir,
                socket_path=socket_path,
                process=process,
                started_monotonic=time.monotonic(),
                _runtime_identity=runtime_identity,
                _config_fd=config_fd,
                _executable_fd=executable_fd,
            )
            config_fd = None
            executable_fd = None
            return running
        except BaseException:
            errors: list[Exception] = []
            if process is not None:
                try:
                    _terminate_process(process)
                except Exception as error:
                    errors.append(error)
            for descriptor in (source_fd, config_fd, executable_fd):
                if descriptor is not None:
                    try:
                        os.close(descriptor)
                    except Exception as error:
                        errors.append(error)
            try:
                _remove_socket(socket_path, socket_dir, runtime_identity)
            except Exception as error:
                errors.append(error)
            if errors:
                raise SandboxUnavailableError("local proxy startup cleanup failed") from errors[0]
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
        runtime_identity = _required_runtime_identity(running)
        deadline = time.monotonic() + timeout_seconds
        try:
            while time.monotonic() < deadline:
                _require_runtime_identity(running.socket_dir, runtime_identity)
                if running.process.poll() is not None:
                    raise SandboxUnavailableError("local proxy exited before readiness")
                try:
                    socket_identity = _private_socket_identity(
                        running.socket_path,
                        running.socket_dir,
                        runtime_identity,
                    )
                except FileNotFoundError:
                    time.sleep(0.01)
                    continue
                running._socket_identity = socket_identity
                return
            raise SandboxUnavailableError("local proxy readiness timed out")
        finally:
            running._release_config_fd()
            running._release_executable_fd()

    def stop(self, running: RunningProxy) -> None:
        if running.closed:
            return

        errors: list[Exception] = []
        if not running._process_stopped:
            try:
                _terminate_process(running.process)
                running._process_stopped = True
            except Exception as error:
                errors.append(error)
        try:
            running._release_config_fd()
        except Exception as error:
            errors.append(error)
        try:
            running._release_executable_fd()
        except Exception as error:
            errors.append(error)
        if not running._socket_removed:
            try:
                runtime_identity = _required_runtime_identity(running)
                _remove_socket(
                    running.socket_path,
                    running.socket_dir,
                    runtime_identity,
                    expected_socket_identity=running._socket_identity,
                )
                running._socket_removed = True
            except Exception as error:
                errors.append(error)

        if errors:
            raise SandboxUnavailableError("local proxy cleanup failed") from errors[0]
        running._closed = True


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
    return cast(MemfdCreate | None, candidate if callable(candidate) else None)


def _killpg() -> KillProcessGroup | None:
    candidate = getattr(os, "killpg", None)
    return cast(KillProcessGroup | None, candidate if callable(candidate) else None)


def _memfd_flags() -> int:
    return int(getattr(os, "MFD_CLOEXEC", 0)) | int(getattr(os, "MFD_ALLOW_SEALING", 0))


def _seal_flags() -> int:
    fcntl = importlib.import_module("fcntl")
    seal_write = int(getattr(fcntl, "F_SEAL_WRITE"))
    seal_grow = int(getattr(fcntl, "F_SEAL_GROW"))
    seal_shrink = int(getattr(fcntl, "F_SEAL_SHRINK"))
    seal_seal = int(getattr(fcntl, "F_SEAL_SEAL"))
    return seal_write | seal_grow | seal_shrink | seal_seal


def _apply_seals(descriptor: int) -> None:
    fcntl = importlib.import_module("fcntl")
    add_seals = int(getattr(fcntl, "F_ADD_SEALS"))
    fcntl.fcntl(descriptor, add_seals, _seal_flags())


def _sealed_config_fd(memfd_create: MemfdCreate, content: bytes) -> int:
    descriptor = memfd_create("oxidelift-proxy-config", _memfd_flags())
    try:
        _write_all(descriptor, content)
        os.lseek(descriptor, 0, os.SEEK_SET)
        _apply_seals(descriptor)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _sealed_executable_fd(memfd_create: MemfdCreate, source_fd: int) -> int:
    descriptor = memfd_create("oxidelift-proxy-exec", _memfd_flags())
    try:
        os.lseek(source_fd, 0, os.SEEK_SET)
        _copy_bounded(source_fd, descriptor)
        os.fchmod(descriptor, 0o700)
        os.lseek(descriptor, 0, os.SEEK_SET)
        _apply_seals(descriptor)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open_and_verify_capability(capability: ProxyExecutableCapability) -> int:
    try:
        candidate = capability.canonical_path.lstat()
        if not stat.S_ISREG(candidate.st_mode):
            raise SandboxUnavailableError("approved proxy executable is unsafe")
        descriptor = os.open(
            capability.canonical_path,
            os.O_RDONLY | int(getattr(os, "O_NOFOLLOW", 0)),
        )
    except OSError as error:
        raise SandboxUnavailableError("approved proxy executable is unsafe") from error
    try:
        metadata = os.fstat(descriptor)
        if _executable_identity(metadata) != (
            capability.device,
            capability.inode,
            capability.size,
            capability.mode,
        ):
            raise SandboxUnavailableError("approved proxy executable identity changed")
        if _digest_descriptor(descriptor) != capability.sha256:
            raise SandboxUnavailableError("approved proxy executable bytes changed")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _copy_bounded(source: int, target: int) -> None:
    copied = 0
    while True:
        chunk = os.read(source, 1024 * 1024)
        if not chunk:
            break
        copied += len(chunk)
        if copied > _MAX_EXECUTABLE_BYTES:
            raise SandboxUnavailableError("approved proxy executable size is unsafe")
        _write_all(target, chunk)


def _digest_descriptor(descriptor: int) -> str:
    digest = hashlib.sha256()
    os.lseek(descriptor, 0, os.SEEK_SET)
    consumed = 0
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk:
            break
        consumed += len(chunk)
        if consumed > _MAX_EXECUTABLE_BYTES:
            raise SandboxUnavailableError("approved proxy executable size is unsafe")
        digest.update(chunk)
    os.lseek(descriptor, 0, os.SEEK_SET)
    return digest.hexdigest()


def _executable_identity(metadata: os.stat_result) -> tuple[int, int, int, int]:
    return (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mode)


def _path_identity(path: Path, *, require_directory: bool = False) -> FileIdentity:
    try:
        metadata = path.lstat()
    except OSError as error:
        raise SandboxUnavailableError("local proxy runtime identity is unavailable") from error
    if require_directory and not stat.S_ISDIR(metadata.st_mode):
        raise SandboxUnavailableError("local proxy runtime identity changed")
    return (metadata.st_dev, metadata.st_ino)


def _require_runtime_identity(path: Path, expected: FileIdentity) -> None:
    if _path_identity(path, require_directory=True) != expected:
        raise SandboxUnavailableError("local proxy runtime identity changed")


def _required_runtime_identity(running: RunningProxy) -> FileIdentity:
    identity = running._runtime_identity
    if identity is None:
        identity = _path_identity(running.socket_dir, require_directory=True)
        running._runtime_identity = identity
    return identity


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


def _write_all(descriptor: int, content: bytes | memoryview[bytes]) -> None:
    view = memoryview(content)
    written = 0
    while written < len(view):
        count = os.write(descriptor, view[written:])
        if count <= 0:
            raise SandboxUnavailableError("could not write anonymous proxy configuration")
        written += count


def _private_socket_identity(
    path: Path,
    socket_dir: Path,
    runtime_identity: FileIdentity,
) -> FileIdentity:
    _require_runtime_identity(socket_dir, runtime_identity)
    path_stat = path.lstat()
    if not stat.S_ISSOCK(path_stat.st_mode):
        raise SandboxUnavailableError("local proxy endpoint is not a Unix socket")
    if stat.S_IMODE(path_stat.st_mode) & 0o077:
        raise SandboxUnavailableError("local proxy endpoint permissions are unsafe")
    if path.parent.resolve(strict=True) != socket_dir:
        raise SandboxUnavailableError("local proxy endpoint escaped its directory")
    return (path_stat.st_dev, path_stat.st_ino)


def _remove_socket(
    path: Path,
    socket_dir: Path,
    runtime_identity: FileIdentity,
    *,
    expected_socket_identity: FileIdentity | None = None,
) -> None:
    _require_runtime_identity(socket_dir, runtime_identity)
    try:
        path_stat = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(path_stat.st_mode):
        raise SandboxUnavailableError("local proxy endpoint is not a Unix socket")
    observed_identity = (path_stat.st_dev, path_stat.st_ino)
    if expected_socket_identity is not None and observed_identity != expected_socket_identity:
        raise SandboxUnavailableError("local proxy endpoint identity changed")
    path.unlink()


def _terminate_process(process: ProxyProcess) -> None:
    if process.poll() is not None:
        process.wait(timeout=0)
        return

    killpg = _killpg()
    if killpg is None:
        raise SandboxUnavailableError("process-group termination is unavailable")
    try:
        killpg(process.pid, _sigterm())
    except ProcessLookupError:
        if process.poll() is not None:
            process.wait(timeout=0)
            return
        raise
    try:
        process.wait(timeout=_PROXY_SHUTDOWN_GRACE_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        killpg(process.pid, _sigkill())
    except ProcessLookupError:
        if process.poll() is not None:
            process.wait(timeout=0)
            return
        raise
    try:
        process.wait(timeout=_PROXY_SHUTDOWN_GRACE_SECONDS)
    except subprocess.TimeoutExpired as error:
        raise SandboxUnavailableError("local proxy process did not terminate") from error
