"""Tests for oxidelift.synthesizer.

All provider interactions use injected fake transports. No network socket
is opened by any code path under test.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from oxidelift.errors import ConfigurationError, UnsupportedSourceError
from oxidelift.synthesizer import (
    MAX_ATTEMPTS,
    MAX_CANDIDATE_BYTES,
    MAX_RESPONSE_BYTES,
    SUPPORTED_PROVIDERS,
    ProviderRequest,
    SynthesisRequest,
    SynthesisResult,
    Transport,
    build_prompt,
    build_request,
    check_candidate,
    describe_configuration,
    extract_candidate,
    extract_text,
    resolve_api_key,
    resolve_provider,
    supported_providers,
    synthesis_enabled,
    synthesize,
)


# ---------------------------------------------------------------------------
# Fake transport helpers
# ---------------------------------------------------------------------------


class StaticTransport:
    """Returns a fixed response string for every request."""

    def __init__(self, response: str) -> None:
        self._response = response
        self.calls: list[tuple[ProviderRequest, str]] = []

    def send(self, request: ProviderRequest, api_key: str) -> str:  # noqa: ARG002
        self.calls.append((request, "<redacted>"))
        return self._response


class FailingTransport:
    """Always raises OSError."""

    def send(self, request: ProviderRequest, api_key: str) -> str:  # noqa: ARG002
        raise OSError("simulated network failure")


class SequenceTransport:
    """Returns responses from a list in order."""

    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self._index = 0

    def send(self, request: ProviderRequest, api_key: str) -> str:  # noqa: ARG002
        response = self._responses[self._index % len(self._responses)]
        self._index += 1
        return response


def _openai_body(content: str) -> str:
    return json.dumps(
        {
            "choices": [
                {"message": {"content": content}}
            ]
        }
    )


def _anthropic_body(text: str) -> str:
    return json.dumps(
        {"content": [{"type": "text", "text": text}]}
    )


def _gemini_body(text: str) -> str:
    return json.dumps(
        {
            "candidates": [
                {"content": {"parts": [{"text": text}]}}
            ]
        }
    )


def _rust_block(body: str = "fn add(a: i64, b: i64) -> i64 { a + b }") -> str:
    return f"```rust\n{body}\n```"


_ENV_OPENAI: dict[str, str] = {
    "OXIDELIFT_LLM_PROVIDER": "openai",
    "OXIDELIFT_LLM_API_KEY": "test-key-openai",
}

_ENV_ANTHROPIC: dict[str, str] = {
    "OXIDELIFT_LLM_PROVIDER": "anthropic",
    "OXIDELIFT_LLM_API_KEY": "test-key-anthropic",
}

_ENV_GEMINI: dict[str, str] = {
    "OXIDELIFT_LLM_PROVIDER": "gemini",
    "OXIDELIFT_LLM_API_KEY": "test-key-gemini",
}

_REQ = SynthesisRequest(
    runtime="python",
    symbol="add",
    signature="fn add(a: i64, b: i64) -> i64",
)


# ---------------------------------------------------------------------------
# Transport is a Protocol, not a class with network state
# ---------------------------------------------------------------------------


def test_transport_is_a_protocol() -> None:
    assert isinstance(StaticTransport(_openai_body("")), Transport)


# ---------------------------------------------------------------------------
# Configuration resolution
# ---------------------------------------------------------------------------


def test_synthesis_enabled_when_provider_set() -> None:
    assert synthesis_enabled({"OXIDELIFT_LLM_PROVIDER": "openai"}) is True


def test_synthesis_disabled_when_provider_unset() -> None:
    assert synthesis_enabled({}) is False


def test_resolve_provider_valid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OXIDELIFT_LLM_PROVIDER", "openai")
    assert resolve_provider() == "openai"


def test_resolve_provider_invalid() -> None:
    with pytest.raises(ConfigurationError, match="unsupported provider"):
        resolve_provider({"OXIDELIFT_LLM_PROVIDER": "notareal"})


def test_resolve_provider_missing() -> None:
    with pytest.raises(ConfigurationError):
        resolve_provider({})


def test_resolve_all_supported_providers() -> None:
    for name in SUPPORTED_PROVIDERS:
        env = {"OXIDELIFT_LLM_PROVIDER": name, "OXIDELIFT_LLM_BASE_URL": "https://x.com"}
        assert resolve_provider(env) == name


def test_resolve_api_key_present() -> None:
    key = resolve_api_key({"OXIDELIFT_LLM_API_KEY": "my-key"})
    assert key == "my-key"


def test_resolve_api_key_missing() -> None:
    with pytest.raises(ConfigurationError):
        resolve_api_key({})


def test_api_key_not_in_describe_configuration() -> None:
    info = describe_configuration(
        {"OXIDELIFT_LLM_PROVIDER": "openai", "OXIDELIFT_LLM_API_KEY": "secret-key"}
    )
    blob = json.dumps(info)
    assert "secret-key" not in blob
    assert info["api_key_present"] is True


def test_describe_configuration_disabled() -> None:
    info = describe_configuration({})
    assert info["enabled"] is False
    assert info["provider"] is None


def test_describe_configuration_enabled() -> None:
    info = describe_configuration(_ENV_OPENAI)
    assert info["enabled"] is True
    assert info["provider"] == "openai"
    assert info["api_key_present"] is True
    assert info["max_attempts"] == MAX_ATTEMPTS


def test_supported_providers_sequence() -> None:
    result = supported_providers()
    assert set(result) == set(SUPPORTED_PROVIDERS)


# ---------------------------------------------------------------------------
# build_request: credential-free
# ---------------------------------------------------------------------------


def test_build_request_openai_no_key() -> None:
    req = build_request(_REQ, provider="openai", model="gpt-4.1", environment={})
    blob = json.dumps(req.body) + json.dumps(req.headers)
    assert "test-key" not in blob
    assert req.auth_header == "authorization"


def test_build_request_anthropic_url() -> None:
    req = build_request(_REQ, provider="anthropic", model="claude-sonnet-4-5", environment={})
    assert "anthropic.com" in req.url
    assert req.auth_header == "x-api-key"


def test_build_request_gemini_url() -> None:
    req = build_request(_REQ, provider="gemini", model="gemini-2.5-pro", environment={})
    assert "googleapis.com" in req.url
    assert req.auth_header == "x-goog-api-key"


def test_build_request_openai_compatible_requires_base_url() -> None:
    with pytest.raises(ConfigurationError, match="OXIDELIFT_LLM_BASE_URL"):
        build_request(_REQ, provider="openai-compatible", model="default", environment={})


def test_build_request_openai_compatible_https_enforced() -> None:
    with pytest.raises(ConfigurationError, match="https"):
        build_request(
            _REQ,
            provider="openai-compatible",
            model="default",
            environment={"OXIDELIFT_LLM_BASE_URL": "http://local:8080"},
        )


def test_build_request_openai_compatible_ok() -> None:
    req = build_request(
        _REQ,
        provider="openai-compatible",
        model="default",
        environment={"OXIDELIFT_LLM_BASE_URL": "https://my.server.com/v1"},
    )
    assert "my.server.com" in req.url


def test_provider_request_to_dict_has_no_key() -> None:
    req = build_request(_REQ, provider="openai", model="gpt-4.1", environment={})
    info = req.to_dict()
    assert "api_key" not in json.dumps(info)


# ---------------------------------------------------------------------------
# build_prompt: value-free
# ---------------------------------------------------------------------------


def test_prompt_contains_symbol() -> None:
    prompt = build_prompt(_REQ)
    assert "add" in prompt
    assert "python" in prompt


def test_prompt_has_no_raw_key_instruction() -> None:
    prompt = build_prompt(_REQ)
    assert "api_key" not in prompt.lower()


# ---------------------------------------------------------------------------
# extract_text: response parsing
# ---------------------------------------------------------------------------


def test_extract_text_openai() -> None:
    raw = _openai_body("hello")
    assert extract_text("openai", raw) == "hello"


def test_extract_text_anthropic() -> None:
    raw = _anthropic_body("hello")
    assert extract_text("anthropic", raw) == "hello"


def test_extract_text_gemini() -> None:
    raw = _gemini_body("hello")
    assert extract_text("gemini", raw) == "hello"


def test_extract_text_refuses_oversized() -> None:
    big = "x" * (MAX_RESPONSE_BYTES + 1)
    with pytest.raises(UnsupportedSourceError, match="exceeds"):
        extract_text("openai", big)


def test_extract_text_refuses_non_json() -> None:
    with pytest.raises(UnsupportedSourceError, match="not valid JSON"):
        extract_text("openai", "not json")


def test_extract_text_refuses_empty_choices() -> None:
    raw = json.dumps({"choices": []})
    with pytest.raises(UnsupportedSourceError):
        extract_text("openai", raw)


# ---------------------------------------------------------------------------
# extract_candidate: single fenced block
# ---------------------------------------------------------------------------


def test_extract_candidate_ok() -> None:
    rust = "fn add(a: i64, b: i64) -> i64 { a + b }"
    result = extract_candidate(f"```rust\n{rust}\n```")
    assert "fn add" in result


def test_extract_candidate_no_block() -> None:
    with pytest.raises(UnsupportedSourceError, match="no fenced rust block"):
        extract_candidate("just prose")


def test_extract_candidate_multiple_blocks() -> None:
    block = "```rust\nfn a() {}\n```"
    with pytest.raises(UnsupportedSourceError, match="more than one"):
        extract_candidate(f"{block}\n{block}")


def test_extract_candidate_oversized() -> None:
    big = "a" * (MAX_CANDIDATE_BYTES + 1)
    with pytest.raises(UnsupportedSourceError, match="exceeds"):
        extract_candidate(f"```rust\n{big}\n```")


def test_extract_candidate_non_printable() -> None:
    with pytest.raises(UnsupportedSourceError, match="non-printable"):
        extract_candidate("```rust\nfn f() { let x = \x01; }\n```")


# ---------------------------------------------------------------------------
# check_candidate: forbidden constructs
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        "fn f() { unsafe { } }",
        "fn f() { include_str!(\"file\"); }",
        "fn f() { std::process::exit(0); }",
        "fn f() { let _ = std::net::TcpStream::connect(\"\"); }",
        "fn f() { std::fs::File::open(\"\"); }",
        "fn f() { let _ = std::env::var(\"\"); }",
        "#![no_std] fn f() {}",
        'extern \"C\" { fn g(); } fn f() {}',
        "fn f() { asm!(\"nop\"); }",
    ],
)
def test_check_candidate_refuses_forbidden(code: str) -> None:
    with pytest.raises(UnsupportedSourceError):
        check_candidate(code)


def test_check_candidate_no_function() -> None:
    with pytest.raises(UnsupportedSourceError, match="no function"):
        check_candidate("let x = 1;")


def test_check_candidate_accepts_clean() -> None:
    check_candidate("fn add(a: i64, b: i64) -> i64 { a + b }")


# ---------------------------------------------------------------------------
# synthesize: end-to-end with injected transport
# ---------------------------------------------------------------------------


def test_synthesize_accepted() -> None:
    rust = "fn add(a: i64, b: i64) -> i64 { a + b }"
    transport = StaticTransport(_openai_body(_rust_block(rust)))
    result = synthesize(_REQ, transport, environment=_ENV_OPENAI)
    assert isinstance(result, SynthesisResult)
    assert result.accepted is True
    assert result.candidate is not None
    assert "fn add" in result.candidate


def test_synthesize_transport_failure() -> None:
    result = synthesize(_REQ, FailingTransport(), environment=_ENV_OPENAI)
    assert result.accepted is False
    assert result.reason_code == "synthesis-transport-failed"


def test_synthesize_no_candidate() -> None:
    transport = StaticTransport(_openai_body("just prose no code"))
    result = synthesize(_REQ, transport, environment=_ENV_OPENAI)
    assert result.accepted is False


def test_synthesize_forbidden_candidate() -> None:
    rust = "fn add(a: i64, b: i64) -> i64 { unsafe { a + b } }"
    transport = StaticTransport(_openai_body(_rust_block(rust)))
    result = synthesize(_REQ, transport, environment=_ENV_OPENAI)
    assert result.accepted is False


def test_synthesize_key_scrubbed_on_transport_error() -> None:
    class LeakyTransport:
        def send(self, request: ProviderRequest, api_key: str) -> str:
            raise OSError(f"header: Bearer {api_key}")

    result = synthesize(_REQ, LeakyTransport(), environment=_ENV_OPENAI)
    assert result.accepted is False
    assert "test-key-openai" not in result.message
    assert "<redacted>" in result.message


def test_synthesize_key_absent_from_result_dict() -> None:
    rust = "fn add(a: i64, b: i64) -> i64 { a + b }"
    transport = StaticTransport(_openai_body(_rust_block(rust)))
    result = synthesize(_REQ, transport, environment=_ENV_OPENAI)
    blob = json.dumps(result.to_dict())
    assert "test-key-openai" not in blob


def test_synthesize_max_attempts_clamped() -> None:
    rust = "fn add(a: i64, b: i64) -> i64 { a + b }"
    transport = StaticTransport(_openai_body(_rust_block(rust)))
    result = synthesize(_REQ, transport, environment=_ENV_OPENAI, max_attempts=999)
    assert result.attempts <= MAX_ATTEMPTS


def test_synthesize_convergence_stops_early() -> None:
    """If diagnostics do not change, the loop exits before spending max_attempts."""
    rust = "fn add(a: i64, b: i64) -> i64 { a + b }"
    good = _openai_body(_rust_block(rust))
    bad = _openai_body("no code block here")
    transport = SequenceTransport([bad, good])
    result = synthesize(_REQ, transport, environment=_ENV_OPENAI, max_attempts=4)
    assert result.attempts <= 2


def test_synthesize_anthropic_provider() -> None:
    rust = "fn add(a: i64, b: i64) -> i64 { a + b }"
    transport = StaticTransport(_anthropic_body(_rust_block(rust)))
    result = synthesize(_REQ, transport, environment=_ENV_ANTHROPIC)
    assert result.accepted is True
    assert result.provider == "anthropic"


def test_synthesize_gemini_provider() -> None:
    rust = "fn add(a: i64, b: i64) -> i64 { a + b }"
    transport = StaticTransport(_gemini_body(_rust_block(rust)))
    result = synthesize(_REQ, transport, environment=_ENV_GEMINI)
    assert result.accepted is True
    assert result.provider == "gemini"


def test_synthesize_provider_missing_raises() -> None:
    rust = "fn add(a: i64, b: i64) -> i64 { a + b }"
    transport = StaticTransport(_openai_body(_rust_block(rust)))
    with pytest.raises(ConfigurationError):
        synthesize(_REQ, transport, environment={})


def test_synthesize_key_missing_raises() -> None:
    rust = "fn add(a: i64, b: i64) -> i64 { a + b }"
    transport = StaticTransport(_openai_body(_rust_block(rust)))
    with pytest.raises(ConfigurationError):
        synthesize(_REQ, transport, environment={"OXIDELIFT_LLM_PROVIDER": "openai"})
