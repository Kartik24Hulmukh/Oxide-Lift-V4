"""Coordinator-owned local PostgreSQL proxy lifecycle boundary.

This module deliberately does not implement a hosted provider connector. It
owns only local process, Unix-socket and runtime-directory lifecycle. Upstream
connection material is passed in a sealed file descriptor by the coordinator;
it is never placed in argv, the ordinary environment or a filesystem-backed
configuration file.

The supported entry point is :meth:`LocalProxyBackend.start_and_wait`. It
either returns a ready lease or performs complete cleanup before raising, so a
caller cannot leak a proxy process, an anonymous configuration descriptor, a
socket or a runtime directory by forgetting to call ``stop``.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import secrets
import signal
import stat
import subprocess
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Protocol

from oxidelift.errors import ConfigurationError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS

CANDIDATE_PROXY_USER: Final = "oxidelift_candidate"
CANDIDATE_PROXY_DATABASE: Final = "oxidelift_shadow"
CANDIDATE_PROXY_ENDPOINT: Final = CANDIDATE_PROXY_SOCKET_ALIAS

APPROVED_PROXY_VERSION: Final = "1.26.1"
# No executable is approved until a reproducible Linux build is reviewed and
# its digest is committed with the integration proof. The empty allowlist is a
# deliberate fail-closed production default.
APPROVED_PROXY_SHA256: Final[frozenset[str]] = frozenset()

MAX_PROXY_PROCESSES: Final = 1
MAX_CANDIDATE_CONNECTIONS: Final = 16
MAX_UPSTREAM_CONNECTIONS: Final = 4
MAX_BUFFER_BYTES: Final = 1024 * 1024
PROXY_STARTUP_TIMEOUT_SECONDS: Final = 15.0
PROXY_SHUTDOWN_GRACE_SECONDS: Final = 5.0
MAX_CAPTURE_BYTES: Final = 16 * 1024
MAX_SEALED_CONFIG_BYTES: Final = 64 * 1024

_RUNTIME_NAME = re.compile(r"^run-[0-9a-f]{32}$")
_SOCKET_NAME = re.compile(r"^proxy-[0-9a-f]{32}\.s\.PGSQL\.6432$")
_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CREDENTIAL_ENV = re.compile(
    r"(?i)(password|passwd|secret|token|credential|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|database[_-]?url|dsn|connection[_-]?string|^pg|^postgres"
    r"|^neon|^aws_|^rds_)"
)


class ProxyBackendError(ConfigurationError):
    """Value-free refusal raised by the local proxy boundary."""


class ProxyProcess(Protocol):
    """The subprocess surface needed by cleanup and deterministic tests."""

    pid: int

    def poll(self) -> int | None: ...

    def terminate(self) -> None: ...

    def kill(self) -> None: ...

    def wait(self, timeout: float | None = None) -> int: ...


ProcessFactory = Callable[..., ProxyProcess]


@dataclass(frozen=True, slots=True)
class ProxyBinary:
    executable: Path
    version: str
    sha256: str


@dataclass(slots=True)
class ProxyLease:
    """In-memory capability for one proxy process and candidate socket bind.

    The capability contains local lifecycle state only and must never be
    serialised. Hosted URI, credential, branch, database and provider API
    material are intentionally absent.

    No field asserts a security property that this module has not observed.
    Upstream TLS verification and candidate network isolation are proven by
    the sandbox and by the hosted connector's own integration evidence, not by
    constructing this object.
    """

    runtime_dir: Path
    socket_path: Path
    process: ProxyProcess
    started_monotonic: float
    _config_fd: int | None = None
    _closed: bool = False

    @property
    def candidate_socket_dir(self) -> Path:
        return self.runtime_dir

    @property
    def candidate_environment(self) -> dict[str, str]:
        return {
            "OXIDELIFT_COW_ENDPOINT": CANDIDATE_PROXY_ENDPOINT,
            "OXIDELIFT_COW_USER": CANDIDATE_PROXY_USER,
            "OXIDELIFT_COW_DATABASE": CANDIDATE_PROXY_DATABASE,
        }

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def configuration_descriptor_open(self) -> bool:
        """Whether the coordinator still holds the anonymous configuration FD."""
        return self._config_fd is not None

    def _release_config_fd(self) -> None:
        descriptor = self._config_fd
        self._config_fd = None
        if descriptor is not None:
            os.close(descriptor)


class LocalProxyBackend:
    """Start, verify and stop one coordinator-owned local proxy.

    The process factory is injectable for deterministic tests, but the backend
    fails closed by default because no proxy executable digest is approved
    yet. A future integration change must select the proxy, add the reviewed
    digest and prove real PostgreSQL and Bubblewrap behaviour before a hosted
    provider status can change.
    """

    def __init__(
        self,
        runtime_root: Path,
        *,
        approved_version: str = APPROVED_PROXY_VERSION,
        approved_digests: frozenset[str] = APPROVED_PROXY_SHA256,
    ) -> None:
        self._runtime_root = runtime_root
        self._approved_version = approved_version
        self._approved_digests = approved_digests

    def inspect_binary(self, executable: Path, version_output: str) -> ProxyBinary:
        path = executable.resolve(strict=True)
        file_stat = path.lstat()
        if stat.S_ISLNK(file_stat.st_mode) or not stat.S_ISREG(file_stat.st_mode):
            raise ProxyBackendError("local proxy executable is not a regular file")
        if not os.access(path, os.X_OK):
            raise ProxyBackendError("local proxy executable is not executable")
        version = _parse_version(version_output)
        if version != self._approved_version:
            raise ProxyBackendError("local proxy version is not approved")
        digest = _sha256_file(path)
        if digest not in self._approved_digests:
            raise ProxyBackendError("local proxy executable digest is not approved")
        return ProxyBinary(path, version, digest)

    def create_runtime_dir(self) -> Path:
        _require_linux_backend()
        root = self._runtime_root.resolve(strict=True)
        _require_private_directory(root, label="runtime root")
        runtime_dir = root / f"run-{secrets.token_hex(16)}"
        runtime_dir.mkdir(mode=0o700)
        _require_private_directory(runtime_dir, label="runtime directory")
        return runtime_dir

    def start_and_wait(
        self,
        binary: ProxyBinary,
        sealed_config: bytes,
        *,
        socket_name: str | None = None,
        pass_fds: Sequence[int] = (),
        process_factory: ProcessFactory = subprocess.Popen,
        timeout_seconds: float = PROXY_STARTUP_TIMEOUT_SECONDS,
    ) -> ProxyLease:
        """Return a ready lease, or clean up completely and raise.

        This is the only supported way to obtain a lease. Any readiness
        refusal terminates the process, closes the coordinator's anonymous
        configuration descriptor and removes the runtime directory before the
        error propagates.
        """
        lease = self.start(
            binary,
            sealed_config,
            socket_name=socket_name,
            pass_fds=pass_fds,
            process_factory=process_factory,
        )
        try:
            self.wait_ready(lease, timeout_seconds=timeout_seconds)
        except BaseException as startup_error:
            try:
                self.stop(lease)
            except ProxyBackendError as cleanup_error:
                raise ProxyBackendError("local proxy startup cleanup failed") from cleanup_error
            raise startup_error
        return lease

    @contextmanager
    def leased(
        self,
        binary: ProxyBinary,
        sealed_config: bytes,
        *,
        socket_name: str | None = None,
        pass_fds: Sequence[int] = (),
        process_factory: ProcessFactory = subprocess.Popen,
        timeout_seconds: float = PROXY_STARTUP_TIMEOUT_SECONDS,
    ) -> Iterator[ProxyLease]:
        """Context-managed lease whose cleanup is loud on failure."""
        lease = self.start_and_wait(
            binary,
            sealed_config,
            socket_name=socket_name,
            pass_fds=pass_fds,
            process_factory=process_factory,
            timeout_seconds=timeout_seconds,
        )
        try:
            yield lease
        finally:
            self.stop(lease)

    def start(
        self,
        binary: ProxyBinary,
        sealed_config: bytes,
        *,
        socket_name: str | None = None,
        pass_fds: Sequence[int] = (),
        process_factory: ProcessFactory = subprocess.Popen,
    ) -> ProxyLease:
        """Launch the proxy without waiting for readiness.

        Prefer :meth:`start_and_wait`. A direct caller owns the cleanup
        contract for every subsequent failure.
        """
        _require_linux_backend()
        if binary.version != self._approved_version:
            raise ProxyBackendError("local proxy version is not approved")
        if binary.sha256 not in self._approved_digests:
            raise ProxyBackendError("local proxy executable digest is not approved")
        if len(sealed_config) > MAX_SEALED_CONFIG_BYTES:
            raise ProxyBackendError("local proxy configuration exceeds the byte limit")
        if b"\x00" in sealed_config:
            raise ProxyBackendError("local proxy configuration is malformed")
        memfd_create = _memfd_create()
        if memfd_create is None:
            raise ProxyBackendError("anonymous memory-backed configuration is unavailable")

        runtime_dir = self.create_runtime_dir()
        actual_socket_name = socket_name or f"proxy-{secrets.token_hex(16)}.s.PGSQL.6432"
        if _SOCKET_NAME.fullmatch(actual_socket_name) is None:
            _remove_runtime_dir(runtime_dir)
            raise ProxyBackendError("local proxy socket name is invalid")
        socket_path = runtime_dir / actual_socket_name
        config_fd: int | None = None
        process: ProxyProcess | None = None
        try:
            config_fd = memfd_create("oxidelift-proxy", 0)
            _write_all(config_fd, sealed_config)
            os.lseek(config_fd, 0, os.SEEK_SET)
            argv = [
                str(binary.executable),
                "-q",
                f"/proc/self/fd/{config_fd}",
            ]
            process = process_factory(
                argv,
                cwd=runtime_dir,
                env=_minimal_proxy_environment(os.environ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                pass_fds=tuple({config_fd, *pass_fds}),
                start_new_session=True,
            )
            lease = ProxyLease(
                runtime_dir=runtime_dir,
                socket_path=socket_path,
                process=process,
                started_monotonic=time.monotonic(),
                _config_fd=config_fd,
            )
            config_fd = None
            return lease
        except BaseException:
            if process is not None:
                _terminate_process(process)
            if config_fd is not None:
                os.close(config_fd)
            _remove_runtime_dir(runtime_dir)
            raise

    def wait_ready(
        self,
        lease: ProxyLease,
        *,
        timeout_seconds: float = PROXY_STARTUP_TIMEOUT_SECONDS,
    ) -> None:
        """Block until the socket is ready, then release the coordinator FD.

        The coordinator's copy of the anonymous configuration descriptor is
        closed on every exit path, so the sealed configuration does not stay
        reachable from the coordinator for the lifetime of the lease.
        """
        if lease.closed:
            raise ProxyBackendError("local proxy lease is already closed")
        try:
            deadline = time.monotonic() + timeout_seconds
            while time.monotonic() < deadline:
                exit_code = lease.process.poll()
                if exit_code is not None:
                    raise ProxyBackendError("local proxy exited before readiness")
                if lease.socket_path.exists():
                    socket_stat = lease.socket_path.lstat()
                    if not stat.S_ISSOCK(socket_stat.st_mode):
                        raise ProxyBackendError("local proxy endpoint is not a Unix socket")
                    if stat.S_IMODE(socket_stat.st_mode) & 0o177:
                        raise ProxyBackendError("local proxy socket permissions are too broad")
                    return
                time.sleep(0.02)
            raise ProxyBackendError("local proxy startup timed out")
        finally:
            lease._release_config_fd()

    def stop(self, lease: ProxyLease) -> None:
        if lease.closed:
            return
        errors: list[str] = []
        try:
            _terminate_process(lease.process)
        except BaseException:
            errors.append("process")
        try:
            lease._release_config_fd()
        except OSError:
            errors.append("configuration")
        try:
            _remove_runtime_dir(lease.runtime_dir)
        except (OSError, ProxyBackendError):
            errors.append("runtime")
        lease._closed = True
        if errors:
            raise ProxyBackendError("local proxy cleanup failed")


def _require_linux_backend() -> None:
    if platform.system() != "Linux":
        raise ProxyBackendError("local proxy backend requires Linux")


def _memfd_create() -> Callable[[str, int], int] | None:
    """Return ``os.memfd_create`` when the running platform provides it.

    The symbol is Linux-only, so a direct reference fails strict type checking
    on Windows runners. Resolving it at runtime keeps one typing contract on
    every platform while preserving the Linux-only product boundary.
    """
    factory: Any = getattr(os, "memfd_create", None)
    if factory is None:
        return None
    return cast_memfd(factory)


def cast_memfd(factory: Any) -> Callable[[str, int], int]:
    """Narrow the runtime-resolved ``memfd_create`` to its documented shape."""

    def create(name: str, flags: int) -> int:
        return int(factory(name, flags))

    return create


def _kill_process_group(pid: int, signal_number: int) -> bool:
    """Signal the process group, returning False when unavailable."""
    killpg: Any = getattr(os, "killpg", None)
    if killpg is None:
        return False
    try:
        killpg(pid, signal_number)
    except OSError:
        return False
    return True


def _signal_number(name: str) -> int | None:
    member = getattr(signal, name, None)
    if member is None:
        return None
    return int(member)


def _parse_version(output: str) -> str:
    match = re.search(r"(?<![0-9])([0-9]+\.[0-9]+\.[0-9]+)(?![0-9])", output)
    if match is None:
        raise ProxyBackendError("local proxy version output is malformed")
    return match.group(1)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > 128 * 1024 * 1024:
                raise ProxyBackendError("local proxy executable exceeds the byte limit")
            digest.update(chunk)
    value = digest.hexdigest()
    if _HEX_SHA256.fullmatch(value) is None:  # pragma: no cover - hashlib invariant
        raise ProxyBackendError("local proxy executable digest is malformed")
    return value


def _minimal_proxy_environment(environ: Mapping[str, str]) -> dict[str, str]:
    safe: dict[str, str] = {}
    for key in ("LANG", "LC_ALL", "TZ"):
        value = environ.get(key)
        if value and not _CREDENTIAL_ENV.search(key):
            safe[key] = value
    safe["PATH"] = "/usr/bin:/bin"
    return safe


def _write_all(fd: int, value: bytes) -> None:
    offset = 0
    while offset < len(value):
        written = os.write(fd, value[offset:])
        if written <= 0:
            raise ProxyBackendError("anonymous proxy configuration write failed")
        offset += written


def _require_private_directory(path: Path, *, label: str) -> None:
    path_stat = path.lstat()
    if stat.S_ISLNK(path_stat.st_mode) or not stat.S_ISDIR(path_stat.st_mode):
        raise ProxyBackendError(f"local proxy {label} is not a real directory")
    if stat.S_IMODE(path_stat.st_mode) != 0o700:
        raise ProxyBackendError(f"local proxy {label} must have mode 0700")
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None or path_stat.st_uid != int(geteuid()):
        raise ProxyBackendError(f"local proxy {label} ownership is invalid")


def _terminate_process(process: ProxyProcess) -> None:
    if process.poll() is not None:
        process.wait(timeout=0)
        return
    sigterm = _signal_number("SIGTERM")
    if sigterm is None or not _kill_process_group(process.pid, sigterm):
        process.terminate()
    try:
        process.wait(timeout=PROXY_SHUTDOWN_GRACE_SECONDS)
        return
    except subprocess.TimeoutExpired:
        pass
    sigkill = _signal_number("SIGKILL")
    if sigkill is None or not _kill_process_group(process.pid, sigkill):
        process.kill()
    process.wait(timeout=PROXY_SHUTDOWN_GRACE_SECONDS)


def _remove_runtime_dir(runtime_dir: Path) -> None:
    if not runtime_dir.exists():
        return
    if _RUNTIME_NAME.fullmatch(runtime_dir.name) is None:
        raise ProxyBackendError("local proxy runtime identity is invalid")
    runtime_stat = runtime_dir.lstat()
    if stat.S_ISLNK(runtime_stat.st_mode) or not stat.S_ISDIR(runtime_stat.st_mode):
        raise ProxyBackendError("local proxy runtime path is unsafe")
    parent = runtime_dir.parent
    parent_fd = _open_directory(parent)
    try:
        runtime_fd = _open_directory(runtime_dir)
        try:
            opened_stat = os.fstat(runtime_fd)
            if (
                opened_stat.st_dev != runtime_stat.st_dev
                or opened_stat.st_ino != runtime_stat.st_ino
            ):
                raise ProxyBackendError("local proxy runtime identity changed")
            _remove_directory_contents(runtime_fd)
        finally:
            os.close(runtime_fd)
        os.rmdir(runtime_dir.name, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def _open_directory(path: Path, *, dir_fd: int | None = None) -> int:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags, dir_fd=dir_fd)


def _remove_directory_contents(directory_fd: int) -> None:
    with os.scandir(directory_fd) as entries:
        for entry in entries:
            entry_stat = entry.stat(follow_symlinks=False)
            if stat.S_ISLNK(entry_stat.st_mode):
                raise ProxyBackendError("local proxy runtime contains a symlink")
            if stat.S_ISDIR(entry_stat.st_mode):
                child_fd = _open_directory(Path(entry.name), dir_fd=directory_fd)
                try:
                    opened_stat = os.fstat(child_fd)
                    if (
                        opened_stat.st_dev != entry_stat.st_dev
                        or opened_stat.st_ino != entry_stat.st_ino
                    ):
                        raise ProxyBackendError("local proxy runtime entry changed")
                    _remove_directory_contents(child_fd)
                finally:
                    os.close(child_fd)
                os.rmdir(entry.name, dir_fd=directory_fd)
                continue
            if stat.S_ISREG(entry_stat.st_mode) or stat.S_ISSOCK(entry_stat.st_mode):
                os.unlink(entry.name, dir_fd=directory_fd)
                continue
            raise ProxyBackendError("local proxy runtime contains a special file")
