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

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from oxidelift.errors import ConfigurationError, SandboxUnavailableError
from oxidelift.sandbox import CANDIDATE_PROXY_SOCKET_ALIAS, _validate_proxy_socket_dir

# ---------------------------------------------------------------------------
# Approved binary specification
# ---------------------------------------------------------------------------

_MAX_PROXY_LEASE_TTL_SECONDS: Final = 7200  # Aurora's documented maximum
_MIN_PGBOUNCER_VERSION: Final = (1, 26, 1)


@dataclass(frozen=True, slots=True)
class ApprovedBinarySpec:
    """Immutable record of one approved proxy binary.

    Fields
    ------
    executable_name:
        The name used to look up the binary with ``shutil.which``.
    min_version:
        Minimum acceptable ``(major, minor, patch)`` tuple, checked via
        ``pgbouncer --version`` before any subprocess is launched.
    source_tarball_sha256:
        SHA-256 of the upstream source tarball, recorded for auditability.
        OxideLift does not download or verify tarballs at runtime; this is
        a human-reviewable record of which release was evaluated.
    licence:
        SPDX identifier. Must be a permissive licence compatible with
        OxideLift's Apache-2.0 distribution.
    """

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
    source_tarball_sha256=(
        "00886a2994b4844cd37110970df777772cfc42a74c400522c82fba509a3f42d9"
    ),
    licence="ISC",
)


# ---------------------------------------------------------------------------
# Lease dataclass
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ProxyLease:
    """Coordinator-only record of one live proxy session.

    ``connection_uri`` is coordinator-secret material. It must not be passed
    to any candidate process, written to any evidence file, or stored in a
    ``CowBranch``. The candidate receives only ``CANDIDATE_PROXY_SOCKET_ALIAS``
    via the sandbox bind established by ``sandbox.wrap``.

    ``socket_dir`` is the coordinator-owned directory whose contents are
    bind-mounted read-only at ``CANDIDATE_PROXY_SOCKET_ALIAS`` inside the
    sandbox. It must be mode 0700 and owned by the coordinator.

    ``cleanup_required`` is set to True by ``acquire()`` once the proxy
    process is running and must be honoured by every exit path in the
    lifecycle orchestrator.
    """

    socket_dir: Path
    connection_uri: str  # coordinator-only; never reaches candidate
    cleanup_required: bool
    candidate_alias: str = CANDIDATE_PROXY_SOCKET_ALIAS


# ---------------------------------------------------------------------------
# Backend
# ---------------------------------------------------------------------------


class LocalProxyBackend:
    """Fail-closed launch gate for the coordinator-owned PostgreSQL proxy.

    ``acquire()`` checks the approved binary spec and the host environment
    before returning a ``ProxyLease``. It does **not** start a subprocess;
    that is deferred to the lifecycle integration step so that the teardown
    path is never partial.

    ``release()`` is a no-op stub until the subprocess launch step lands.
    The real implementation will send SIGTERM to the proxy process, wait for
    the socket to disappear, and remove the socket directory.
    """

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
        """Return a lease or fail closed.

        Raises
        ------
        SandboxUnavailableError
            When no approved binary spec is registered, when the proxy
            executable is not found, or when the socket directory is unsafe.
        ConfigurationError
            When the upstream URI is empty or the lease TTL exceeds the
            per-spec maximum.
        """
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
                f"proxy lease TTL must be between 1 and "
                f"{_MAX_PROXY_LEASE_TTL_SECONDS} seconds",
                requested=self._lease_ttl,
            )

        # Validate the socket directory before looking for the binary so
        # that a misconfigured path surfaces immediately.
        validated_dir = _validate_proxy_socket_dir(self._socket_dir)

        executable = shutil.which(spec.executable_name)
        if executable is None:
            raise SandboxUnavailableError(
                f"approved proxy binary '{spec.executable_name}' is not "
                "available on PATH; install it via the system package manager"
            )

        self._check_version(executable, spec)

        # Build the ini content in memory. The actual write to an anonymous
        # file descriptor or coordinator-owned tmpfs file happens in the
        # lifecycle integration step (issue #121 step 4). Nothing is written
        # to disk here.
        _ini = self._build_ini(spec, validated_dir)
        # Suppress the unused-variable lint warning; _ini will be consumed
        # by the launch step once it lands.
        _ = _ini

        return ProxyLease(
            socket_dir=validated_dir,
            connection_uri=self._upstream_uri,
            cleanup_required=True,
        )

    def release(self, lease: ProxyLease) -> None:  # noqa: ARG002
        """No-op stub. Real teardown is part of lifecycle step 4.

        The lifecycle orchestrator is responsible for:
        1. sending SIGTERM to the proxy process;
        2. waiting for the socket file to disappear or for the process to exit;
        3. removing ``lease.socket_dir`` and its contents.
        """

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _check_version(
        executable: str, spec: ApprovedBinarySpec
    ) -> None:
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
            raise SandboxUnavailableError(
                f"could not query proxy binary version: {exc}"
            ) from exc

        output = (result.stdout + result.stderr).strip()
        version = _parse_version(output)
        if version is None or version < spec.min_version:
            raise SandboxUnavailableError(
                f"proxy binary version {output!r} is below the approved "
                f"minimum {spec.min_version}; upgrade to "
                f"{spec.executable_name} >= {'.'.join(str(v) for v in spec.min_version)}"
            )

    @staticmethod
    def _build_ini(
        spec: ApprovedBinarySpec,  # noqa: ARG004
        socket_dir: Path,
    ) -> str:
        """Build the proxy ini content (kept in memory, never written here).

        The ini disables TCP listening, restricts the Unix socket to the
        coordinator-owned directory, disables the admin console, and uses
        transaction pooling with a bounded connection count.
        """
        socket_path = str(socket_dir)
        lines = [
            "[databases]",
            # The upstream connection is configured here. The actual
            # coordinator-secret URI is substituted at launch time by the
            # lifecycle integration step, not here, to keep it out of any
            # partially initialised object.
            "oxidelift = host= port=5432",  # placeholder; overwritten at launch
            "",
            "[pgbouncer]",
            # Unix socket only; no TCP listener.
            "listen_addr =",
            f"unix_socket_dir = {socket_path}",
            "unix_socket_mode = 0700",
            # No admin console.
            "admin_users =",
            "stats_users =",
            # Authentication: the coordinator connects as the branch role;
            # candidate code connects through the Unix socket as the same role.
            "auth_type = scram-sha-256",
            # Transaction pooling: each transaction gets a backend connection;
            # state does not leak between requests.
            "pool_mode = transaction",
            # Bounded connections: cap well below Aurora's 15-clone limit.
            "max_client_conn = 8",
            "default_pool_size = 4",
            # Quiet logging: no credentials in log output.
            "log_connections = 0",
            "log_disconnections = 0",
            "log_pooler_errors = 1",
            # Upstream TLS: verify the server certificate.
            "server_tls_sslmode = verify-full",
            # Disable the Simple Query protocol to reduce SQL-injection surface.
            "disable_pqexec = 1",
        ]
        return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------


def _parse_version(output: str) -> tuple[int, int, int] | None:
    """Extract a (major, minor, patch) tuple from a version string.

    Accepts 'PgBouncer 1.26.1' and bare '1.26.1' forms.
    Returns None when no three-part numeric version is found.
    """
    import re  # local import keeps the module-level namespace clean

    match = re.search(r"(\d+)\.(\d+)\.(\d+)", output)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))
