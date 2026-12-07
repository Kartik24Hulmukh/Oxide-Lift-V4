from __future__ import annotations

from oxidelift.shadow import fingerprint as fp


def test_fingerprint_is_stable_for_equivalent_structures() -> None:
    left = {"name": "Ada", "scores": [1, 2, 3], "active": True}
    right = {"name": "Grace", "scores": [9, 8, 7], "active": False}
    assert fp.fingerprint(left) == fp.fingerprint(right)


def test_fingerprint_changes_with_shape() -> None:
    assert fp.fingerprint({"a": 1}) != fp.fingerprint({"a": "1"})
    assert fp.fingerprint([1, 2]) != fp.fingerprint({"0": 1, "1": 2})


def test_sensitive_values_are_never_retained() -> None:
    node = fp.structure({"password": "hunter2", "email": "a@b.co"})
    assert node["fields"]["password"] == {"t": "string", "sensitive": True}
    assert node["fields"]["email"] == {"t": "string", "sensitive": True}
    assert "hunter2" not in fp.canonical_structure(node)


def test_structure_is_value_free_accepts_generated_structures() -> None:
    for value in [
        {"a": [1, 2, 3]},
        {"token": "secret", "n": 5, "items": [{"x": 1.5}]},
        ["text", 1, True, None],
    ]:
        assert fp.structure_is_value_free(fp.structure(value))


def test_structure_is_value_free_rejects_raw_values() -> None:
    assert not fp.structure_is_value_free({"t": "string", "value": "leak"})
    assert not fp.structure_is_value_free({"t": "object", "raw": {}})
    assert not fp.structure_is_value_free({"t": "mystery"})


def test_size_bucket_hides_exact_length() -> None:
    assert fp.size_bucket(0) == "0"
    assert fp.size_bucket(1) == "<=1"
    assert fp.size_bucket(3) == "<=4"
    assert fp.size_bucket(1000) == "<=1024"
    assert fp.is_bucket(fp.size_bucket(777))


def test_duration_and_status_and_content_type_classes() -> None:
    assert fp.is_duration_bucket(fp.duration_bucket_ns(5_000))
    assert fp.duration_bucket_ns(-1) == "unknown"
    assert fp.status_class(503) == "5xx"
    assert fp.status_class(None) == "unknown"
    assert fp.status_class(700) == "invalid"
    assert fp.content_type_class("application/json; charset=utf-8") == "json"
    assert fp.content_type_class("text/html") == "text"
    assert fp.content_type_class(None) == "unknown"
