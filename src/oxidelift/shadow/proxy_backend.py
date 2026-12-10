"""Fail-closed local PostgreSQL proxy backend for hosted CoW replay.

The backend validates the proxy contract and returns a coordinator-only lease.
A lease is bound to the exact executable bytes, filesystem identity and version
that were reviewed. The lifecycle revalidates this capability immediately
before launch; a source-archive digest is provenance, not binary approval.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import urllib.parse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS, validate_proxy_socket_dir

_MAX_PROXY_LEASE_TTL_SECONDS: Final = 7200
_MIN_PGBOUNCER_VERSION: Final[tuple[int, int, int]] = (1, 26, 1)
_VERSION_PATTERN: Final = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_VERSION_PROBE_TIMEOUT_SECONDS: Final = 5
_MAX_EXECUTABLE_BYTES: Final = 64 * 1024 * 1024
_DEFAULT_POSTGRES_PORT: Final = 5432
_SAFE_HOST: Final = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_SAFE_DBNAME: Final = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$")
_UNSUPPORTED_UPSTREAM: Final = "upstream URI is not a supported postgresql:// target"
_PENDING_DIGEST: Final = "PENDING_LIVE_BUILD_VERIFICATION"

WhichCallable = Callable[[str], str | None]
ValidatorCallable = Callable[[Path], Path]
VersionRunnerCallable = Callable[[str], str]


class VersionProcess(Protocol):
    """Bounded subprocess surface used for the descriptor version probe."""

    @property
    def returncode(self) -> int: ...

    @property
       def stdout(self) -> str: ...

    @property
    def stderr(self) -> str: ...


class DescriptorVersionRunner(Protocol):
    """Run a bounded version probe against an already opened executable."""

    def __call__(
        self,
        args: Sequence[str],
        *,
        pass_fds: Sequence[int],
        timeout: int,
    ) -> VersionProcess:
        """Execute the probe without exposing the executable pathname."""
        ...


@dataclass(frozen=True, slots=True)
class ApprovedBinarySpec:
    """Immutable record of one approved proxy binary."""

    executable_name: str
    min_version: tuple[int, int, int]
    source_tarball_sha256: str
    licence: str
    executable_sha256: str = _PENDING_DIGEST


APPROVED_PROXY: Final[ApprovedBinarySpec | None] = ApprovedBinarySpec(
    executable_name="pgbouncer",
    min_version=_MIN_PGBOUNCER_VERSION,
    source_tarball_sha256=(
        "00886a2994b4844cd37110970df777772cfc42a74c400522c82fba509a3f42d9"
    ),
    licence="ISC",
    executable_sha256=_PENDING_DIGEST,
)


@dataclass(frozen=True, slots=True)
class ProxyExecutableCapability:
    """In-memory identity of the executable approved by the launch gate."""

    canonical_path: Path
    sha256: str
    version: tuple[int, int, int]
    device: int
    inode: int
    size: int
    mode: int


@dataclass(frozen=True, slots=True)
class ProxyLease:
    """Coordinator-only record of one proxy session; never serialised."""

    socket_dir: Path
    connection_uri: str
    cleanup_required: bool
    executable: ProxyExecutableCapability | None = None
    candidate_alias: str = CANDIDATE_PROXY_SOCKET_ALIAS


def _default_version_runner(executable: str) -> str:
    """Compatibility seam for tests; production uses the descriptor probe."""
    try:
        result = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            timeout=_VERSION_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SandboxUnavailableError("could not query proxy binary version") from error
    return (result.stdout + result.stderr).strip()


def _default_descriptor_version_runner(
    args: Sequence[str],
    *,
    pass_fds: Sequence[int],
    timeout: int,
) -> VersionProcess:
    try:
        return subprocess.run(
            args,
            pass_fds=pass_fds,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SandboxUnavailableError("could not query proxy binary version") from error


def _sha256_of_file(path: Path) -> str:
    """Return a bounded SHA-256 for compatibility with existing tooling/tests."""
    try:
        descriptor = os.open(path, os.O_RDONLY | _no_follow_flag())
    except OSError as error:
        raise SandboxUnavailableError("approved proxy executable is unsafe") from error
    try:
        metadata = os.fstat(descriptor)
        _require_safe_executable(metadata)
        return _digest_descriptor(descriptor)
    finally:
        os.close(descriptor)


def _parse_upstream_uri(uri: str) -> tuple[str, int, str] | None:
    """Return a conservative host, port and database mapping, or ``None``."""
    try:
        parsed = urllib.parse.urlsplit(uri.strip())
        if parsed.scheme not in ("postgresql", "postgres"):
            return None
        host = parsed.hostname or ""
        port = parsed.port if parsed.port is not None else _DEFAULT_POSTGRES_PORT
    except ValueError:
        return None
    dbname = urllib.parse.unquote(parsed.path.lstrip("/")) or "postgres"
    if _SAFE_HOST.fullmatch(host) is None or _SAFE_DBNAME.fullmatch(dbname) is None:
        return None
    if not 1 <= port <= 65535:
        return None
    return host, port, dbname


class LocalProxyBackend:
    """Validate one proxy executable and return a byte-bound capability."""

    def __init__(
        self,
        socket_dir: Path,
        upstream_uri: str,
        *,
        lease_ttl_seconds: int = 3600,
        approved_spec: ApprovedBinarySpec | None = APPROVED_PROXY,
        which: WhichCallable | None = None,
        validator: ValidatorCallable | None = None,
        version_runner: VersionRunnerCallable | None = None,
        descriptor_version_runner: DescriptorVersionRunner | None = None,
    ) -> None:
        self._socket_dir = socket_dir
        self._upstream_uri = upstream_uri
        self._lease_ttl = lease_ttl_seconds
        self._approved_spec = approved_spec
        self._which: WhichCallable = which if which is not None else shutil.which
        self._validator: ValidatorCallable = (
            validator if validator is not None else validate_proxy_socket_dir
        )
        self._version_runner = version_runner
        self._descriptor_version_runner: DescriptorVersionRunner = (
            descriptor_version_runner
            if descriptor_version_runner is not None
            else _default_descriptor_version_runner
        )

    def acquire(self) -> ProxyLease:
        spec = self._approved_spec
        if spec is None:
            raise SandboxUnavailableError("no approved proxy binary is registered")
        if not self._upstream_uri or not self._upstream_uri.strip():
            raise ConfigurationError(
                "upstream URI must be a non-empty string", component="LocalProxyBackend"
            )
        if _parse_upstream_uri(self._upstream_uri) is None:
            raise ConfigurationError(_UNSUPPORTED_UPSTREAM, component="LocalProxyBackend")
        if self._lease_ttl < 1 or self._lease_ttl > _MAX_PROXY_LEASE_TTL_SECONDS:
            raise ConfigurationError(
                "proxy lease TTL must be between 1 and "
                f"{_MAX_PROXY_LEASE_TTL_SECONDS} seconds",
                requested=self._lease_ttl,
            )

        validated_dir = self._validator(self._socket_dir)
        executable = self._which(spec.executable_name)
        if executable is None:
            raise SandboxUnavailableError("approved proxy binary is not available on PATH")
        capability = self._validate_executable(Path(executable), spec)
        _ = self._build_ini(spec, validated_dir, self._upstream_uri)
        return ProxyLease(
            socket_dir=validated_dir,
            connection_uri=self._upstream_uri,
            cleanup_required=True,
            executable=capability,
        )

    def release(self, lease: ProxyLease) -> None:
        del lease

    def _validate_executable(
        self, executable: Path, spec: ApprovedBinarySpec
    ) -> ProxyExecutableCapability:
        if spec.executable_sha256 == _PENDING_DIGEST:
            raise SandboxUnavailableError(
                "approved proxy executable digest has not been recorded; "
                "hosted proxy launch is refused"
            )
        if re.fullmatch(r"[0-9a-f]{64}", spec.executable_sha256) is None:
            raise ConfigurationError("approved proxy executable digest is malformed")
        try:
            candidate = executable.lstat()
            if not stat.S_ISREG(candidate.st_mode):
                raise SandboxUnavailableError("approved proxy executable is unsafe")
            descriptor = os.open(executable, os.O_RDONLY | _no_follow_flag())
            canonical = executable.resolve(strict=True)
        except OSError as error:
            raise SandboxUnavailableError("approved proxy executable is unsafe") from error
        try:
            metadata = os.fstat(descriptor)
            _require_safe_executable(metadata)
            if _identity(metadata) != _identity(candidate):
                raise SandboxUnavailableError("approved proxy executable identity changed")
            digest = _digest_descriptor(descriptor)
            if digest != spec.executable_sha256:
                raise SandboxUnavailableError(
                    "approved proxy executable digest does not match the reviewed pin"
                )
            version = self._probe_version(descriptor, canonical, spec)
            after = os.fstat(descriptor)
            if _identity(after) != _identity(metadata):
                raise SandboxUnavailableError("approved proxy executable identity changed")
            if _digest_descriptor(descriptor) != digest:
                raise SandboxUnavailableError("approved proxy executable bytes changed")
        finally:
            os.close(descriptor)
        return ProxyExecutableCapability(
            canonical_path=canonical,
            sha256=digest,
            version=version,
            device=metadata.st_dev,
            inode=metadata.st_ino,
            size=metadata.st_size,
            mode=metadata.st_mode,
        )

    def _probe_version(
        self,
        descriptor: int,
        canonical: Path,
        spec: ApprovedBinarySpec,
    ) -> tuple[int, int, int]:
        if self._version_runner is not None:
            output = self._version_runner(str(canonical))
        else:
            if os.name != "posix" or not Path("/proc/self/fd").is_dir():
                raise SandboxUnavailableError(
                    "descriptor-bound proxy version probing requires Linux procfs"
                )
            result = self._descriptor_version_runner(
                [f"/proc/self/fd/{descriptor}", "--version"],
                pass_fds=(descriptor,),
                timeout=_VERSION_PROBE_TIMEOUT_SECONDS,
            )
            output = (result.stdout + result.stderr).strip()
        version = _parse_version(output)
        minimum = ".".join(str(part) for part in spec.min_version)
        if version is None:
            raise SandboxUnavailableError(
                "proxy binary did not report a parseable version; expected "
                f"{spec.executable_name} >= {minimum}"
            )
        if version < spec.min_version:
            raise SandboxUnavailableError(
                "proxy binary version is below the approved minimum; upgrade to "
                f"{spec.executable_name} >= {minimum}"
            )
        return version

    @staticmethod
    def _build_ini(
        spec: ApprovedBinarySpec,
        socket_dir: Path,
        upstream_uri: str,
    ) -> str:
        del spec
        upstream = _parse_upstream_uri(upstream_uri)
        if upstream is None:
            raise ConfigurationError(_UNSUPPORTED_UPSTREAM, component="LocalProxyBackend")
        host, port, dbname = upstream
        lines = [
            "[databases]",
            f"oxidelift_shadow = host={host} port={port} dbname={dbname}",
            "",
            "[pgbouncer]",
            "listen_addr =",
            f"unix_socket_dir = {socket_dir}",
            "unix_socket_mode = 0700",
            "admin_users =",
            "stats_users =",
            "auth_type = scram-sha-256",
            "pool_mode = transaction",
            "max_client_conn = 16",
            "default_pool_size = 4",
            "log_connections = 0",
            "log_disconnections = 0",
            "log_pooler_errors = 1",
            "server_tls_sslmode = verify-full",
            "disable_pqexec = 1",
            "ignore_startup_parameters = extra_float_digits,search_path",
        ]
        return "\n".join(lines) + "\n"


def _no_follow_flag() -> int:
    return int(getattr(os, "O_NOFOLLOW", 0))


def _require_safe_executable(metadata: os.stat_result) -> None:
    if not stat.S_ISREG(metadata.st_mode) or not metadata.st_mode & 0o111:
        raise SandboxUnavailableError("approved proxy executable is unsafe")
    if metadata.st_size <= 0 or metadata.st_size > _MAX_EXECUTABLE_BYTES:
        raise SandboxUnavailableError("approved proxy executable size is unsafe")


def _identity(metadata: os.stat_result) -> tuple[int, int, int, int]:
    return (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mode)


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


def _parse_version(output: str) -> tuple[int, int, int] | None:
    match = _VERSION_PATTERN.search(output)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))
