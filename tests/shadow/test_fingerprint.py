from __future__ import annotations

from oxidelift.shadow import fingerprint as fp
from oxidelift.util import canonical_json


def test_fingerprint_is_stable_for_equivalent_structures() -> None:
    left = {"name": "Ada", "scores": [1, 2, 3], "active": True}
    right = {"name": "Eve", "scores": [9, 8, 7], "active": False}
    assert fp.fingerprint(left) == fp.fingerprint(right)


def test_fingerprint_changes_with_shape() -> None:
    assert fp.fingerprint({"a": 1}) != fp.fingerprint({"a": "1"})
    assert fp.fingerprint([1, 2]) != fp.fingerprint({"0": 1, "1": 2})
    assert fp.fingerprint({"name": "Ada"}) != fp.fingerprint({"name": "Grace"})


def test_sensitive_values_are_never_retained() -> None:
    node = fp.structure({"password": "hunter2", "email": "a@b.co"})
    assert node["fields"]["password"] == {"t": "string", "sensitive": True}
    assert node["fields"]["email"] == {"t": "string", "sensitive": True}
    assert "hunter2" not in canonical_json(node)
    assert "a@b.co" not in canonical_json(node)


def test_sensitive_values_do_not_leak_length() -> None:
    short = fp.structure({"password": "a"})
    long = fp.structure({"password": "a" * 4096})
    assert short == long


def test_nested_fields_inherit_sensitivity() -> None:
    node = fp.structure({"credentials": {"value": "secret", "items": ["x"]}})
    nested = node["fields"]["credentials"]["fields"]
    assert nested["value"]["sensitive"] is True


def test_value_like_keys_are_hashed() -> None:
    node = fp.structure({"user@example.com": 1})
    key = next(iter(node["fields"]))
    assert key.startswith("#")
    assert "example.com" not in key


def test_structure_is_value_free_accepts_generated_structures() -> None:
    for value in [
        {"a": [1, 2, 3]},
        {"token": "secret", "n": 5, "items": [{"x": 1.5}]},
        ["text", 1, True, None],
        b"bytes",
    ]:
        assert fp.structure_is_value_free(fp.structure(value))


def test_structure_is_value_free_rejects_raw_values() -> None:
    assert not fp.structure_is_value_free({"t": "string", "value": "leak"})
    assert not fp.structure_is_value_free({"t": "object", "raw": {}})
    assert not fp.structure_is_value_free({"t": "mystery"})
    assert not fp.structure_is_value_free({"t": "string", "len_bucket": "17"})
    assert not fp.structure_is_value_free("string")


def test_deep_nesting_is_truncated() -> None:
    value: object = "leaf"
    for _ in range(40):
        value = {"next": value}
    assert fp.structure_is_value_free(fp.structure(value))


def test_size_bucket_hides_exact_length() -> None:
    assert fp.size_bucket(0) == "0"
    assert fp.size_bucket(1) == "<=1"
    assert fp.size_bucket(3) == "<=4"
    assert fp.size_bucket(1000) == "<=1024"
    assert fp.is_bucket(fp.size_bucket(777))


def test_duration_and_status_and_content_type_classes() -> None:
    assert fp.is_duration_bucket(fp.duration_bucket_ns(5_000))
    assert fp.duration_bucket_ns(-1) == "unknown"
    assert fp.duration_bucket_ns(10) == "<=1us"
    assert fp.status_class(503) == "5xx"
    assert fp.status_class(None) == "unknown"
    assert fp.status_class(700) == "invalid"
    assert fp.content_type_class("application/json; charset=utf-8") == "json"
    assert fp.content_type_class("application/vnd.api+json") == "json"
    assert fp.content_type_class("text/html") == "text"
    assert fp.content_type_class("application/octet-stream") == "binary"
    assert fp.content_type_class(None) == "unknown"


def test_is_sensitive_name_covers_common_identifiers() -> None:
    for name in [
        "Authorization",
        "api_key",
        "userEmail",
        "phone",
        "cardNumber",
        "first_name",
        "last-name",
        "fullName",
        "given_name",
        "family-name",
    ]:
        assert fp.is_sensitive_name(name)
    assert not fp.is_sensitive_name("count")
