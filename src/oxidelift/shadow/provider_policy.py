"""Executable credential-scope policy for copy-on-write database providers.

``docs/PHASE2_SCOPE.md`` allows a provider-specific connector only after its
credentials and endpoint scopes are documented in ``docs/COW_PROVIDERS.md``.
This module turns that rule into code so it cannot be forgotten: a provider
whose registry status is ``contract-only`` is refused, and credential-shaped
environment variables are stripped before any candidate or replay process is
spawned.

Nothing here performs network access or implements a connector.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from oxidelift.errors import ConfigurationError

ProviderStatus = Literal["implemented", "contract-only", "connector-approved"]

DOCUMENT: Final = "docs/COW_PROVIDERS.md"
BRANCH_PREFIX: Final = "oxidelift-shadow-"
DEFAULT_BRANCH_TTL_SECONDS: Final = 3600

_CREDENTIAL_NAME: Final = re.compile(
    r"(?i)(password|passwd|secret|token|credential|session|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|database[_-]?url|dsn|conn(ection)?[_-]?string"
    r"|^pg[a-z]*$|^postgres|^neon|^aws_|^rds_|^oxidelift_[a-z0-9_]*(key|token|secret)$)"
)


@dataclass(frozen=True, slots=True)
class ProviderScope:
    """The documented, least-privilege contract for one CoW provider."""

    name: str
    status: ProviderStatus
    documented_in: str
    required_operations: tuple[str, ...]
    forbidden_operations: tuple[str, ...]
    credential_env: tuple[str, ...]
    maximum_branch_ttl_seconds: int
    maximum_concurrent_branches: int
    open_verification_items: tuple[str, ...]

    @property
    def connector_permitted(self) -> bool:
        """A connector may exist only for an approved, fully documented scope."""
        return self.status in {"implemented", "connector-approved"} and not (
            self.open_verification_items
        )


_LOCAL: Final = ProviderScope(
    name="local",
    status="implemented",
    documented_in=f"{DOCUMENT}#annex-a-local-filesystem-implemented",
    required_operations=("copy_directory", "remove_directory"),
    forbidden_operations=("network_access", "credential_use"),
    credential_env=(),
    maximum_branch_ttl_seconds=3600,
    maximum_concurrent_branches=64,
    open_verification_items=(),
)

_NEON: Final = ProviderScope(
    name="neon",
    status="contract-only",
    documented_in=f"{DOCUMENT}#annex-b-neon-verification-recorded-connector-still-refused",
    required_operations=(
        "create_branch_from_source",
        "read_branch_endpoint",
        "reconcile_or_sweep_own_prefixed_branches",
        "delete_branch",
    ),
    forbidden_operations=(
        "delete_or_modify_parent_branch",
        "create_or_delete_project",
        "manage_organisation_members",
        "manage_api_keys",
        "export_data_outside_branch",
        "retry_ambiguous_mutation",
    ),
    credential_env=("OXIDELIFT_NEON_API_KEY",),
    maximum_branch_ttl_seconds=3600,
    maximum_concurrent_branches=8,
    open_verification_items=(
        "provider test double must prove cleanup on success failure and cancellation",
        "candidate environment and persisted evidence leak tests are not implemented",
        "concurrency cap and orphan sweep are not implemented",
        "coordinator-owned local proxy for the candidate endpoint is not implemented (issue #111)",
    ),
)

_AURORA: Final = ProviderScope(
    name="aurora",
    status="contract-only",
    documented_in=(
        f"{DOCUMENT}"
        "#annex-c-amazon-aurora-postgresql-verification-recorded-connector-still-refused"
    ),
    required_operations=(
        "clone_source_cluster",
        "create_clone_instance",
        "describe_clone_endpoint",
        "reconcile_or_sweep_own_prefixed_clones",
        "delete_clone_instance",
        "delete_clone_cluster",
    ),
    forbidden_operations=(
        "delete_or_modify_source_cluster",
        "modify_backup_retention",
        "share_or_copy_snapshot",
        "act_outside_naming_prefix",
        "retry_ambiguous_mutation",
    ),
    credential_env=(
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ),
    maximum_branch_ttl_seconds=7200,
    # Aurora produces a full copy rather than a copy-on-write clone beyond 15
    # clones of one source, so stay well below that and refuse rather than
    # silently degrade into an expensive full copy.
    maximum_concurrent_branches=8,
    # Annex C's three documentation items are resolved. What remains is
    # implementation proof, so the refusal reason stays truthful instead of
    # citing questions that are now answered.
    open_verification_items=(
        "provider test double must prove cleanup on success failure and cancellation",
        "candidate environment and persisted evidence leak tests are not implemented",
        "concurrency cap and orphan sweep are not implemented",
        "iam policy is not yet validated in the aws policy simulator, including "
        "whether request-tag conditions are evaluated on the clone restore action",
        "coordinator-owned local proxy for the candidate endpoint is not implemented (issue #111)",
    ),
)

REGISTRY: Final[Mapping[str, ProviderScope]] = MappingProxyType(
    {scope.name: scope for scope in (_LOCAL, _NEON, _AURORA)}
)


def provider_names() -> tuple[str, ...]:
    """Every provider named in the contract document, in stable order."""
    return tuple(sorted(REGISTRY))


def scope_for(name: str) -> ProviderScope:
    """Return the documented scope, refusing providers with no annex."""
    scope = REGISTRY.get(name)
    if scope is None:
        raise ConfigurationError(
            f"unknown copy-on-write provider: {name}",
            known=list(provider_names()),
            document=DOCUMENT,
        )
    return scope


def ensure_connector_permitted(name: str) -> ProviderScope:
    """Refuse a connector whose scope is not documented and approved."""
    scope = scope_for(name)
    if not scope.connector_permitted:
        raise ConfigurationError(
            f"copy-on-write connector is not permitted for provider {name}",
            status=scope.status,
            document=scope.documented_in,
            open_items=list(scope.open_verification_items),
        )
    return scope


def ensure_branch_ttl(name: str, ttl_seconds: int) -> int:
    """Clamp-free TTL validation: an out-of-contract TTL is a refusal."""
    scope = scope_for(name)
    if ttl_seconds < 1 or ttl_seconds > scope.maximum_branch_ttl_seconds:
        raise ConfigurationError(
            f"branch ttl for {name} must be between 1 and "
            f"{scope.maximum_branch_ttl_seconds} seconds",
            requested=ttl_seconds,
            document=scope.documented_in,
        )
    return ttl_seconds


def ensure_lifecycle_ttl(name: str, ttl_seconds: int) -> int:
    """Validate a branch TTL for the generic lifecycle helper.

    A registered provider is held to its own documented ceiling, so Aurora's
    verified 7200-second maximum is honoured instead of a hardcoded global
    window that would refuse a contract-legal request.

    An unregistered name cannot reach production, because every real connector
    must first pass :func:`ensure_connector_permitted`, which only resolves
    registered providers. Such names are therefore held to the conservative
    default ceiling so in-repository test doubles exercise the same refusal
    path instead of bypassing TTL validation entirely.
    """
    if name in REGISTRY:
        return ensure_branch_ttl(name, ttl_seconds)
    if ttl_seconds < 1 or ttl_seconds > DEFAULT_BRANCH_TTL_SECONDS:
        raise ConfigurationError(
            f"branch ttl for {name} must be between 1 and "
            f"{DEFAULT_BRANCH_TTL_SECONDS} seconds",
            requested=ttl_seconds,
            document=DOCUMENT,
        )
    return ttl_seconds


def ensure_branch_name(name: str) -> str:
    """Require the sweepable naming prefix so orphans can always be found."""
    if not name.startswith(BRANCH_PREFIX) or len(name) <= len(BRANCH_PREFIX):
        raise ConfigurationError(
            f"copy-on-write branch names must start with {BRANCH_PREFIX!r}",
            requested=name,
            document=DOCUMENT,
        )
    return name


def document_anchor(name: str) -> str:
    """The ``docs/COW_PROVIDERS.md`` heading anchor for one provider annex."""
    documented_in = scope_for(name).documented_in
    _, separator, anchor = documented_in.partition("#")
    if not separator or not anchor:
        raise ConfigurationError(
            f"provider {name} has no annex anchor",
            documented_in=documented_in,
            document=DOCUMENT,
        )
    return anchor


def is_credential_name(key: str) -> bool:
    """True when an environment variable name looks like a credential."""
    return _CREDENTIAL_NAME.search(key) is not None


def candidate_environment(environ: Mapping[str, str]) -> dict[str, str]:
    """Strip credential-shaped variables before spawning candidate code.

    ``AGENTS.md`` invariant 5 requires that candidate and replay execution never
    receive provider credentials. Allow-listing is not used here because a
    candidate legitimately needs ordinary variables such as ``PATH``; instead
    every credential-shaped name, and every name declared by any provider scope,
    is removed.
    """
    declared = {
        variable for scope in REGISTRY.values() for variable in scope.credential_env
    }
    return {
        key: value
        for key, value in environ.items()
        if key not in declared and not is_credential_name(key)
    }


def credential_leak_report(environ: Mapping[str, str]) -> tuple[str, ...]:
    """Names that must not be present in a candidate environment, for tests."""
    declared = {
        variable for scope in REGISTRY.values() for variable in scope.credential_env
    }
    return tuple(
        sorted(key for key in environ if key in declared or is_credential_name(key))
    )
