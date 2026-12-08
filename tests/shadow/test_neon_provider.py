from __future__ import annotations

import json
import urllib.error
from datetime import UTC, datetime
from typing import Any

import pytest

from oxidelift.errors import ConfigurationError, OxideLiftError
from oxidelift.shadow.cow import CowBranch
from oxidelift.shadow.providers.neon import NeonCowProvider

_AUTH_MARKER = "offline-neon-marker"
_PARENT_ID = "br-parent123"
_BRANCH_ID = "br-child123"
_HOST = "ep-example.us-east-2.aws.neon.tech"
_URI = "postgresql://" + "appuser:testpassword@" + _HOST + "/appdb?sslmode=require"


class _FakeTransport:
    def __init__(self) -> None:
        self.requests: list[tuple[str, str, dict[str, Any] | None]] = []
        self.responses: list[bytes | Exception] = []
        self.authorization: list[str | None] = []
        self.uri = _URI
        self.fail_delete = False
        self.parent_id_override: str | None = None

    def __call__(self, request: Any, timeout: float) -> bytes:
        body = request.data
        payload = None if body is None else json.loads(body)
        self.requests.append((request.get_method(), request.full_url, payload))
        self.authorization.append(request.get_header("Authorization"))
        assert timeout == 5
        if self.responses:
            response = self.responses.pop(0)
            if isinstance(response, Exception):
                raise response
            return response
        if request.get_method() == "DELETE" and self.fail_delete:
            raise urllib.error.HTTPError(request.full_url, 503, "failed", {}, None)
        if request.get_method() == "POST":
            branch = payload["branch"]
            return json.dumps(
                {
                    "branch": {
                        "id": _BRANCH_ID,
                        "name": branch["name"],
                        "parent_id": self.parent_id_override or branch["parent_id"],
                    },
                    "endpoints": [],
                }
            ).encode()
        if request.get_method() == "GET":
            return json.dumps({"uri": self.uri}).encode()
        return b"{}"


def _provider(monkeypatch: pytest.MonkeyPatch, transport: _FakeTransport) -> NeonCowProvider:
    monkeypatch.setenv("NEON_TEST_TOKEN", _AUTH_MARKER)
    return NeonCowProvider(
        api_base_url="https://console.neon.tech/api/v2",
        project_id="project123",
        parent_branch_id=_PARENT_ID,
        database="appdb",
        role="appuser",
        allowed_endpoint_suffixes=("neon.tech",),
        credential_env_var="NEON_TEST_TOKEN",
        timeout_seconds=5,
        transport=transport,
    )


def test_create_delete_keeps_connection_secret_in_coordinator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = _FakeTransport()
    provider = _provider(monkeypatch, transport)

    branch = provider.create_branch(_PARENT_ID, 120)

    assert branch == CowBranch(
        "neon",
        _BRANCH_ID,
        f"postgresql://{_HOST}/appdb?sslmode=require",
    )
    assert _AUTH_MARKER not in repr(provider)
    assert _AUTH_MARKER not in repr(branch)
    assert "testpassword" not in repr(branch)
    assert transport.authorization[0] == "Bearer " + _AUTH_MARKER
    assert provider.connection_uri(branch) == _URI
    assert transport.requests[0][0:2] == (
        "POST",
        "https://console.neon.tech/api/v2/projects/project123/branches",
    )
    payload = transport.requests[0][2]
    assert payload is not None
    assert payload["branch"]["parent_id"] == _PARENT_ID
    assert payload["branch"]["name"].startswith("oxidelift-")
    expiration = datetime.fromisoformat(payload["branch"]["expires_at"])
    assert expiration.tzinfo == UTC
    assert 115 <= (expiration - datetime.now(UTC)).total_seconds() <= 120
    assert payload["endpoints"] == [{"type": "read_write"}]
    assert transport.requests[1][0:2] == (
        "GET",
        "https://console.neon.tech/api/v2/projects/project123/connection_uri"
        "?branch_id=br-child123&database_name=appdb&role_name=appuser",
    )

    provider.destroy_branch(branch)

    assert transport.requests[-1][0:2] == (
        "DELETE",
        "https://console.neon.tech/api/v2/projects/project123/branches/br-child123",
    )
    with pytest.raises(OxideLiftError, match="connection handle"):
        provider.connection_uri(branch)


def test_authorization_and_failures_are_redacted(monkeypatch: pytest.MonkeyPatch) -> None:
    transport = _FakeTransport()
    transport.responses.append(
        urllib.error.HTTPError(
            "https://console.neon.tech/api/v2/projects/project123/branches",
            500,
            _AUTH_MARKER,
            {},
            None,
        )
    )
    provider = _provider(monkeypatch, transport)

    with pytest.raises(OxideLiftError) as raised:
        provider.create_branch(_PARENT_ID, 120)

    assert raised.value.code == "NEON_REQUEST_FAILED"
    assert _AUTH_MARKER not in str(raised.value)
    assert _AUTH_MARKER not in repr(raised.value)
    assert transport.requests[0][0] == "POST"
    assert _AUTH_MARKER not in transport.requests[0][1]


def test_wrong_source_and_ttl_are_refused_before_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = _FakeTransport()
    provider = _provider(monkeypatch, transport)

    with pytest.raises(OxideLiftError, match="source"):
        provider.create_branch("br-other", 120)
    with pytest.raises(OxideLiftError, match="TTL"):
        provider.create_branch(_PARENT_ID, 29)
    with pytest.raises(OxideLiftError, match="TTL"):
        provider.create_branch(_PARENT_ID, 3601)

    assert transport.requests == []


def test_parent_binding_mismatch_cleans_up_exact_created_branch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = _FakeTransport()
    transport.parent_id_override = "br-someone-else"
    provider = _provider(monkeypatch, transport)

    with pytest.raises(OxideLiftError, match="unexpected parent"):
        provider.create_branch(_PARENT_ID, 120)

    assert [request[0] for request in transport.requests] == ["POST", "DELETE"]


def test_disallowed_endpoint_host_triggers_partial_create_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = _FakeTransport()
    transport.uri = "postgresql://" + "appuser:testpassword@attacker.invalid/db"
    provider = _provider(monkeypatch, transport)

    with pytest.raises(OxideLiftError) as raised:
        provider.create_branch(_PARENT_ID, 120)

    assert raised.value.code == "NEON_ENDPOINT_NOT_ALLOWED"
    assert [request[0] for request in transport.requests] == ["POST", "GET", "DELETE"]
    assert transport.requests[-1][1].endswith(f"/branches/{_BRANCH_ID}")


def test_partial_create_cleanup_failure_is_actionable_without_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = _FakeTransport()
    transport.uri = "postgresql://" + "appuser:testpassword@attacker.invalid/db"
    transport.fail_delete = True
    provider = _provider(monkeypatch, transport)

    with pytest.raises(OxideLiftError) as raised:
        provider.create_branch(_PARENT_ID, 120)

    assert raised.value.code == "NEON_CLEANUP_FAILED"
    assert raised.value.details == {"branch_id": _BRANCH_ID}
    assert _AUTH_MARKER not in str(raised.value)
    assert [request[0] for request in transport.requests] == ["POST", "GET", "DELETE"]


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (b"not-json", "NEON_RESPONSE_INVALID"),
        (b"x" * (1_048_577), "NEON_RESPONSE_INVALID"),
    ],
)
def test_malformed_and_oversized_responses_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
    response: bytes,
    code: str,
) -> None:
    transport = _FakeTransport()
    transport.responses.append(response)
    provider = _provider(monkeypatch, transport)

    with pytest.raises(OxideLiftError) as raised:
        provider.create_branch(_PARENT_ID, 120)

    assert raised.value.code == code
    assert len(transport.requests) == 1


def test_timeout_and_network_errors_are_value_free(monkeypatch: pytest.MonkeyPatch) -> None:
    transport = _FakeTransport()
    transport.responses.append(TimeoutError(_AUTH_MARKER))
    provider = _provider(monkeypatch, transport)

    with pytest.raises(OxideLiftError) as raised:
        provider.create_branch(_PARENT_ID, 120)

    assert raised.value.code == "NEON_REQUEST_FAILED"
    assert _AUTH_MARKER not in str(raised.value)


def test_delete_404_is_idempotent_and_forged_ids_are_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = _FakeTransport()
    provider = _provider(monkeypatch, transport)
    branch = provider.create_branch(_PARENT_ID, 120)
    transport.responses.append(
        urllib.error.HTTPError(
            "https://console.neon.tech/api/v2/projects/project123/branches/br-child123",
            404,
            "missing",
            {},
            None,
        )
    )

    provider.destroy_branch(branch)
    provider.destroy_branch(branch)

    assert [request[0] for request in transport.requests[-2:]] == ["DELETE", "DELETE"]
    forged = CowBranch("neon", "br-forged", f"postgresql://{_HOST}/appdb")
    with pytest.raises(OxideLiftError, match="does not belong"):
        provider.destroy_branch(forged)


def test_configuration_requires_https_and_endpoint_allowlist(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = _FakeTransport()
    monkeypatch.setenv("NEON_TEST_TOKEN", _AUTH_MARKER)
    with pytest.raises(ConfigurationError, match="HTTPS"):
        NeonCowProvider(
            api_base_url="http://console.neon.tech/api/v2",
            project_id="project123",
            parent_branch_id=_PARENT_ID,
            database="appdb",
            role="appuser",
            allowed_endpoint_hosts=(_HOST,),
            credential_env_var="NEON_TEST_TOKEN",
            transport=transport,
        )
    with pytest.raises(ConfigurationError, match="allowlist"):
        NeonCowProvider(
            api_base_url="https://console.neon.tech/api/v2",
            project_id="project123",
            parent_branch_id=_PARENT_ID,
            database="appdb",
            role="appuser",
            credential_env_var="NEON_TEST_TOKEN",
            transport=transport,
        )
