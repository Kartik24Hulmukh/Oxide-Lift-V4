"""Fail-closed local PostgreSQL proxy launch gate for hosted CoW replay.

The source release establishes provenance, but only a reviewed executable digest
can authorise a process launch. ``LocalProxyBackend`` therefore returns a lease
that contains an immutable executable capability. The lifecycle reopens and
rehashes that exact executable immediately before ``exec``.

No subprocess is launched when the production registry has no approved
executable digest. Neon and Aurora remain contract-only.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import platform
import re
import shutil
import stat
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS, validate_proxy_socket_dir

_MAX_PROXY_LEASE_TTL_SECONDS: Final = 7200
_MAX_PROXY_EXECUTABLE_BYTES: Final = 64 * 1024 * 1024
_MIN_PGBOUNCER_VERSION: Final[tuple[int, int, int]] = (1, 26, 1)
_VERSION_PATTERN: Final = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_SHA256_PATTERN: Final = re.compile(r"[0-9a-f]{64}")
_VERSION_PROBE_TIMEOUT_SECONDS: Final = 5

WhichCallable = Callable[[str], str | None]
ValidatorCallable = Callable[[Path], Path]
VersionRunnerCallable = Callable[[str], str]


@dataclass(frozen=True, slots=True)
class ApprovedBinarySpec:
    """Reviewed source provenance and, separately, an executable approval."""

    executable_name: str
    min_version: tuple[int, int, int]
    source_tarball_sha256: str
    executable_sha256: str | None
    licence: str


@dataclass(frozen=True, slots=True)
class ExecutableCapability:
    """In-memory identity of the exact executable accepted by the launch gate."""

    path: Path
    sha256: str
    version: tuple[int, int, int]
    device: int
    inode: int
    size: int
    mode: int


ExecutableValidatorCallable = Callable[[str, ApprovedBinarySpec], ExecutableCapability]


# PgBouncer 1.26.1 source provenance, published 2026-10-14.
# Release: https://github.com/pgbouncer/pgbouncer/releases/tag/pgbouncer_1_26_1
# The source digest is not an executable approval. ``executable_sha256`` remains
# empty until a reproducible Linux build and real integration proof are reviewed.
APPROVED_PROXY: Final[ApprovedBinarySpec] = ApprovedBinarySpec(
    executable_name="pgbouncer",
    min_version=_MIN_PGBOUNCER_VERSION,
    source_tarball_sha256=(
        "00886a2994b4844cd37110970df777772cfc42a74c400522c82fba509a3f42d9"
    ),
    executable_sha256=None,
    licence="ISC",
)


@dataclass(frozen=True, slots=True)
class ProxyLease:
    """Coordinator-only capability for one proxy session; never serialised."""

    socket_dir: Path
    connection_uri: str
    executable: ExecutableCapability
    cleanup_required: bool
    candidate_alias: str = CANDIDATE_PROXY_SOCKET_ALIAS


def _default_version_runner(executable: str) -> str:
    try:
        result = subprocess.run(
            [executable, "--version"],
            capture_output=True,
            text=True,
            timeout=_VERSION_PROBE_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SandboxUnavailableError(
            "could not query proxy binary version"
        ) from error
    return (result.stdout + result.stderr).strip()


def _default_executable_validator(
    executable: str, spec: ApprovedBinarySpec
) -> ExecutableCapability:
    """Authenticate a bounded Linux executable before it is ever executed."""
    if platform.system() != "Linux":
        raise SandboxUnavailableError("local proxy executable approval requires Linux")
    expected_digest = spec.executable_sha256
    if expected_digest is None or _SHA256_PATTERN.fullmatch(expected_digest) is None:
        raise SandboxUnavailableError("no approved proxy executable digest is registered")

    supplied = Path(executable)
    try:
        supplied_stat = supplied.lstat()
    except OSError as error:
        raise SandboxUnavailableError("approved proxy executable is unavailable") from error
    if stat.S_ISLNK(supplied_stat.st_mode):
        raise SandboxUnavailableError("approved proxy executable must not be a symlink")

    try:
        canonical = supplied.resolve(strict=True)
        descriptor = os.open(
            canonical,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as error:
        raise SandboxUnavailableError("approved proxy executable is unavailable") from error

    try:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_size < 1:
            raise SandboxUnavailableError("approved proxy executable is not a regular file")
        if file_stat.st_size > _MAX_PROXY_EXECUTABLE_BYTES:
            raise SandboxUnavailableError("approved proxy executable exceeds the size limit")
        if file_stat.st_mode & 0o111 == 0:
            raise SandboxUnavailableError("approved proxy executable is not executable")

        digest = hashlib.sha256()
        remaining = _MAX_PROXY_EXECUTABLE_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
        if remaining <= 0 and os.read(descriptor, 1):
            raise SandboxUnavailableError("approved proxy executable exceeds the size limit")
        observed_digest = digest.hexdigest()
    finally:
        os.close(descriptor)

    if not hmac.compare_digest(observed_digest, expected_digest):
        raise SandboxUnavailableError("proxy executable digest is not approved")

    return ExecutableCapability(
        path=canonical,
        sha256=observed_digest,
        version=(0, 0, 0),
        device=file_stat.st_dev,
        inode=file_stat.st_ino,
        size=file_stat.st_size,
        mode=file_stat.st_mode,
    )


class LocalProxyBackend:
    """Validate the coordinator-owned proxy contract without launching it."""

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
        executable_validator: ExecutableValidatorCallable | None = None,
    ) -> None:
        self._socket_dir = socket_dir
        self._upstream_uri = upstream_uri
        self._lease_ttl = lease_ttl_seconds
        self._approved_spec = approved_spec
        self._which: WhichCallable = which if which is not None else shutil.which
        self._validator: ValidatorCallable = (
            validator if validator is not None else validate_proxy_socket_dir
        )
        self._version_runner: VersionRunnerCallable = (
            version_runner if version_runner is not None else _default_version_runner
        )
        self._executable_validator: ExecutableValidatorCallable = (
            executable_validator
            if executable_validator is not None
            else _default_executable_validator
        )

    def acquire(self) -> ProxyLease:
        """Return a lease only after authenticating source policy and executable."""
        spec = self._approved_spec
        if spec is None:
            raise SandboxUnavailableError("no approved proxy binary is registered")
        if spec.executable_sha256 is None:
            raise SandboxUnavailableError("no approved proxy executable digest is registered")
        if not self._upstream_uri or not self._upstream_uri.strip():
            raise ConfigurationError(
                "upstream URI must be a non-empty string",
                component="LocalProxyBackend",
            )
        if self._lease_ttl < 1 or self._lease_ttl > _MAX_PROXY_LEASE_TTL_SECONDS:
            raise ConfigurationError(
                "proxy lease TTL must be between 1 and "
                f"{_MAX_PROXY_LEASE_TTL_SECONDS} seconds",
                requested=self._lease_ttl,
            )

        validated_dir = self._validator(self._socket_dir)
        executable = self._which(spec.executable_name)
        if executable is None:
            raise SandboxUnavailableError(
                f"approved proxy binary '{spec.executable_name}' is not available on PATH"
            )

        capability = self._executable_validator(executable, spec)
        version = self._check_version(str(capability.path), spec)
        capability = ExecutableCapability(
            path=capability.path,
            sha256=capability.sha256,
            version=version,
            device=capability.device,
            inode=capability.inode,
            size=capability.size,
            mode=capability.mode,
        )
        _ = self._build_ini(spec, validated_dir)
        return ProxyLease(
            socket_dir=validated_dir,
            connection_uri=self._upstream_uri,
            executable=capability,
            cleanup_required=True,
        )

    def release(self, lease: ProxyLease) -> None:
        del lease

    def _check_version(
        self, executable: str, spec: ApprovedBinarySpec
    ) -> tuple[int, int, int]:
        output = self._version_runner(executable)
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
    def _build_ini(spec: ApprovedBinarySpec, socket_dir: Path) -> str:
        del spec
        lines = [
            "[databases]",
            "oxidelift_shadow = host= port=5432",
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


def _parse_version(output: str) -> tuple[int, int, int] | None:
    match = _VERSION_PATTERN.search(output)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))
