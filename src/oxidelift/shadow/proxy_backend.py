"""Fail-closed local PostgreSQL proxy backend for hosted CoW replay.

This module implements build-order step 2 of issue #121:
``LocalProxyBackend`` and ``ProxyLease`` without any provider API logic.

The only binary approved for use as the coordinator-owned proxy is
PgBouncer 1.26.1 (ISC licence, pgbouncer/pgbouncer). Its source tarball
SHA-256 is pinned here and must not be changed without a reviewed commit.
Until a binary spec exists in ``APPROVED_PROXY``, ``acquire()`` refuses.

No subprocess is launched by this module. The real launch and teardown happen
in the lifecycle integration step (issue #121 step 4), which will also write
the ini content to an anonymous ``memfd`` or a coordinator-owned tmpfs file.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS, validate_proxy_socket_dir

_MAX_PROXY_LEASE_TTL_SECONDS: Final = 7200
_MIN_PGBOUNCER_VERSION: Final[tuple[int, int, int]] = (1, 26, 1)
_VERSION_PATTERN: Final = re.compile(r"(\d+)\.(\d+)\.(\d+)")


@dataclass(frozen=True, slots=True)
class ApprovedBinarySpec:
    """Immutable record of one approved proxy binary."""

    executable_name: str
    min_version: tuple[int, int, int]
    source_tarball_sha256: str
    licence: str


# PgBouncer 1.26.1, published 2026-10-14.
# Source: https://github.com/pgbouncer/pgbouncer/releases/tag/pgbouncer_1_26_1
# Tarball SHA-256 (pgbouncer-1.26.1.tar.gz, 898647 bytes):
#   00886a2994b4844cd37110970df777772cfc42a74c400522c82fba509a3f42d9
# Licence: ISC (pgbouncer/pgbouncer COPYRIGHT, retrieved 2026-12-10)
# CVEs patched in this release: CVE-2026-107350, CVE-2026-107349, CVE-2026-107348
APPROVED_PROXY: Final[ApprovedBinarySpec | None] = ApprovedBinarySpec(
    executable_name="pgbouncer",
    min_version=_MIN_PGBOUNCER_VERSION,
    source_tarball_sha256=("00886a2994b4844cd37110970df777772cfc42a74c400522c82fba509a3f42d9"),
    licence="ISC",
)


@dataclass(frozen=True, slots=True)
class ProxyLease:
    """Coordinator-only record of one live proxy session.

    ``connection_uri`` never reaches candidate code, evidence or a
    ``CowBranch``. The candidate receives only ``candidate_alias`` through
    the Bubblewrap bind.
    """

    socket_dir: Path
    connection_uri: str
    cleanup_required: bool
    candidate_alias: str = CANDIDATE_PROXY_SOCKET_ALIAS


class LocalProxyBackend:
    """Fail-closed launch gate for the coordinator-owned PostgreSQL proxy."""

    def __init__(
        self,
        socket_dir: Path,
        upstream_uri: str,
        *,
        lease_ttl_seconds: int = 3600,
        approved_spec: ApprovedBinarySpec | None = APPROVED_PROXY,
    ) -> None:
        self._socket_dir = socket_dir
        self._upstream_uri = upstream_uri
        self._lease_ttl = lease_ttl_seconds
        self._approved_spec = approved_spec

    def acquire(self) -> ProxyLease:
        """Validate the launch contract and return a coordinator-only lease."""
        spec = self._approved_spec
        if spec is None:
            raise SandboxUnavailableError(
                "no approved proxy binary is registered; "
                "see src/oxidelift/shadow/proxy_backend.py APPROVED_PROXY"
            )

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

        validated_dir = validate_proxy_socket_dir(self._socket_dir)
        executable = shutil.which(spec.executable_name)
        if executable is None:
            raise SandboxUnavailableError(
                f"approved proxy binary '{spec.executable_name}' is not "
                "available on PATH; install it via the system package manager"
            )

        self._check_version(executable, spec)
        self._build_ini(spec, validated_dir)
        return ProxyLease(
            socket_dir=validated_dir,
            connection_uri=self._upstream_uri,
            cleanup_required=True,
        )

    def release(self, lease: ProxyLease) -> None:
        """No-op stub. Real teardown is part of lifecycle step 4."""
        del lease

    @staticmethod
    def _check_version(executable: str, spec: ApprovedBinarySpec) -> None:
        """Refuse the binary if its version is below the approved minimum."""
        try:
            result = subprocess.run(
                [executable, "--version"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SandboxUnavailableError(f"could not query proxy binary version: {exc}") from exc

        output = (result.stdout + result.stderr).strip()
        version = _parse_version(output)
        if version is None or version < spec.min_version:
            minimum = ".".join(str(part) for part in spec.min_version)
            raise SandboxUnavailableError(
                f"proxy binary version {output!r} is below the approved "
                f"minimum {spec.min_version}; upgrade to "
                f"{spec.executable_name} >= {minimum}"
            )

    @staticmethod
    def _build_ini(spec: ApprovedBinarySpec, socket_dir: Path) -> str:
        """Build in-memory proxy configuration without writing it to disk."""
        del spec
        lines = [
            "[databases]",
            "oxidelift = host= port=5432",
            "",
            "[pgbouncer]",
            "listen_addr =",
            f"unix_socket_dir = {socket_dir}",
            "unix_socket_mode = 0700",
            "admin_users =",
            "stats_users =",
            "auth_type = scram-sha-256",
            "pool_mode = transaction",
            "max_client_conn = 8",
            "default_pool_size = 4",
            "log_connections = 0",
            "log_disconnections = 0",
            "log_pooler_errors = 1",
            "server_tls_sslmode = verify-full",
            "disable_pqexec = 1",
        ]
        return "\n".join(lines) + "\n"


def _parse_version(output: str) -> tuple[int, int, int] | None:
    """Extract a three-part numeric version tuple from a version string."""
    match = _VERSION_PATTERN.search(output)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))
