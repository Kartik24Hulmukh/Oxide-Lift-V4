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
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS, validate_proxy_socket_dir

_MAX_PROXY_LEASE_TTL_SECONDS: Final = 7200
_MIN_PGBOUNCER_VERSION: Final[tuple[int, int, int]] = (1, 26, 1)
_VERSION_PATTERN: Final = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_VERSION_PROBE_TIMEOUT_SECONDS: Final = 5
_MAX_EXECUTABLE_BYTES: Final = 64 * 1024 * 1024
_DIGEST_PATTERN: Final = re.compile(r"[0-9a-f]{64}")

WhichCallable = Callable[[str], str | None]
ValidatorCallable = Callable[[Path], Path]
VersionRunnerCallable = Callable[[str], str]


@dataclass(frozen=True, slots=True)
class ApprovedBinarySpec:
    """Immutable approval record for one proxy implementation.

    ``source_tarball_sha256`` records source provenance. ``executable_sha256``
    approves the exact installed executable and is intentionally unset until a
    reproducible build and independent review establish it.
    """

    executable_name: str
    min_version: tuple[int, int, int]
    source_tarball_sha256: str
    executable_sha256: str | None
    licence: str


# PgBouncer 1.26.1 source provenance. A production executable is deliberately
# not approved yet. Adding executable_sha256 requires a reproducible build,
# review of that exact digest and the real Linux integration proof in #121.
APPROVED_PROXY: Final[ApprovedBinarySpec | None] = ApprovedBinarySpec(
    executable_name="pgbouncer",
    min_version=_MIN_PGBOUNCER_VERSION,
    source_tarball_sha256=(
        "00886a2994b4844cd37110970df777772cfc42a74c400522c82fba509a3f42d9"
    ),
    executable_sha256=None,
    licence="ISC",
)


@dataclass(frozen=True, slots=True)
class ProxyExecutableCapability:
    """In-memory identity of the exact executable approved by the launch gate."""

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
    executable: ProxyExecutableCapability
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
        raise SandboxUnavailableError("could not query proxy binary version") from error
    return (result.stdout + result.stderr).strip()


class LocalProxyBackend:
    """Validate one proxy binary and return a capability bound to its bytes."""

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

    def acquire(self) -> ProxyLease:
        spec = self._approved_spec
        if spec is None:
            raise SandboxUnavailableError("no approved proxy binary is registered")
        if not self._upstream_uri or not self._upstream_uri.strip():
            raise ConfigurationError(
                "upstream URI must be a non-empty string", component="LocalProxyBackend"
            )
        if self._lease_ttl < 1 or self._lease_ttl > _MAX_PROXY_LEASE_TTL_SECONDS:
            raise ConfigurationError(
                "proxy lease TTL must be between 1 and "
                f"{_MAX_PROXY_LEASE_TTL_SECONDS} seconds",
                requested=self._lease_ttl,
            )
        if spec.executable_sha256 is None:
            raise SandboxUnavailableError(
                "no reviewed proxy executable digest is registered; hosted proxy launch is refused"
            )
        if _DIGEST_PATTERN.fullmatch(spec.executable_sha256) is None:
            raise ConfigurationError("approved proxy executable digest is malformed")

        validated_dir = self._validator(self._socket_dir)
        executable = self._which(spec.executable_name)
        if executable is None:
            raise SandboxUnavailableError("approved proxy binary is not available on PATH")
        capability = self._validate_executable(Path(executable), spec)
        _ = self._build_ini(spec, validated_dir)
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
        try:
            canonical = executable.resolve(strict=True)
            descriptor = os.open(canonical, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError as error:
            raise SandboxUnavailableError("approved proxy executable is unsafe") from error
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or not metadata.st_mode & 0o111:
                raise SandboxUnavailableError("approved proxy executable is unsafe")
            if metadata.st_size <= 0 or metadata.st_size > _MAX_EXECUTABLE_BYTES:
                raise SandboxUnavailableError("approved proxy executable size is unsafe")
            digest = _digest_descriptor(descriptor)
        finally:
            os.close(descriptor)

        expected = spec.executable_sha256
        if expected is None or digest != expected:
            raise SandboxUnavailableError("proxy executable digest is not approved")
        version = self._check_version(str(canonical), spec)
        return ProxyExecutableCapability(
            canonical_path=canonical,
            sha256=digest,
            version=version,
            device=metadata.st_dev,
            inode=metadata.st_ino,
            size=metadata.st_size,
            mode=metadata.st_mode,
        )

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
            "unix_socket_mode = 0600",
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
