"""Refuse non-local copy-on-write endpoints before candidate execution.

``docs/COW_PROVIDERS.md`` lifecycle step 3 says the candidate never receives
provider credentials, the endpoint, or anything that can reconstruct them.
Even a credential-free hosted PostgreSQL URI discloses host, port, database
and network topology to candidate code and gives sandbox-escaping code a
direct target.

Until the coordinator-owned local proxy tracked in issue #111 exists, only
the registered local filesystem provider may expose an endpoint to the
candidate. Every other provider name is refused at this boundary before any
candidate process is launched.
"""

from __future__ import annotations

import re
from typing import Final

from oxidelift.errors import ConfigurationError

ENDPOINT_ENV: Final = "OXIDELIFT_COW_ENDPOINT"
MAX_ENDPOINT_LENGTH: Final = 512

_LOCAL_PROVIDERS: Final = frozenset({"local"})
_CONTROL_OR_SPACE: Final = re.compile(r"[\x00-\x20\x7f]")


def _refuse(message: str, provider: str) -> ConfigurationError:
    """Build a value-free refusal that never echoes the rejected endpoint."""
    return ConfigurationError(
        f"copy-on-write endpoint rejected: {message}", provider=provider
    )


def _ensure_local_path(provider: str, endpoint: str) -> str:
    if len(endpoint) > MAX_ENDPOINT_LENGTH:
        raise _refuse("endpoint exceeds the permitted length", provider)
    if _CONTROL_OR_SPACE.search(endpoint):
        raise _refuse(
            "endpoint contains control characters or whitespace", provider
        )
    if "://" in endpoint or "@" in endpoint:
        raise _refuse(
            "a filesystem provider endpoint must not be a URL", provider
        )
    if "?" in endpoint or "#" in endpoint:
        raise _refuse(
            "a filesystem provider endpoint must not carry a query", provider
        )
    return endpoint


def ensure_endpoint_safe(provider: object, endpoint: object) -> str:
    """Return a candidate-safe endpoint, otherwise fail closed.

    Issue #111 prohibits exposing any non-``local`` provider endpoint to
    candidate code until a coordinator-owned local proxy ships. Hosted and
    unregistered providers are refused here before a candidate process is
    launched; the hosted URL safety machinery will return once the proxy
    design is reviewed and merged.
    """
    if not isinstance(provider, str) or not provider:
        raise _refuse("provider name must be a non-empty string", "unknown")
    if not isinstance(endpoint, str) or not endpoint:
        raise _refuse("endpoint must be a non-empty string", provider)
    if provider not in _LOCAL_PROVIDERS:
        raise _refuse(
            "hosted copy-on-write providers must not expose an endpoint to "
            "the candidate (see issue #111)",
            provider,
        )
    return _ensure_local_path(provider, endpoint)


def candidate_endpoint_env(provider: object, endpoint: object) -> dict[str, str]:
    """Build the only candidate variable permitted for a CoW endpoint."""
    return {ENDPOINT_ENV: ensure_endpoint_safe(provider, endpoint)}
