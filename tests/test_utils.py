from __future__ import annotations

from tlswaf.utils import (
    clamp_text,
    is_ip_address,
    is_local_host,
    normalize_hostname,
    redact_mapping,
    sha256_hex,
    uniq,
)


def test_is_ip_address() -> None:
    assert is_ip_address("127.0.0.1")
    assert is_ip_address("::1")
    assert not is_ip_address("example.com")


def test_is_local_host() -> None:
    assert is_local_host("localhost")
    assert is_local_host("127.0.0.1")
    assert is_local_host("::1")
    assert not is_local_host("example.com")
    assert not is_local_host("8.8.8.8")
    # Private ranges are not "local" by default; scope policy handles them explicitly.
    assert not is_local_host("192.168.1.10")
    assert not is_local_host("10.0.0.1")


def test_normalize_hostname() -> None:
    assert normalize_hostname("EXAMPLE.COM.") == "example.com"


def test_redact_mapping() -> None:
    data = {"password": "secret", "token": "abc", "name": "ok", "nested": {"api_key": "x"}}
    redacted = redact_mapping(data)
    assert redacted["password"] == "[REDACTED]"
    assert redacted["token"] == "[REDACTED]"
    assert redacted["name"] == "ok"
    assert redacted["nested"]["api_key"] == "[REDACTED]"


def test_sha256_hex() -> None:
    assert len(sha256_hex(b"abc")) == 64


def test_clamp_text() -> None:
    assert clamp_text("short", max_chars=10) == "short"
    long = "x" * 50
    clamped = clamp_text(long, max_chars=30)
    assert clamped.endswith("...[truncated]...")


def test_uniq() -> None:
    assert uniq(["a", "b", "a", "c"]) == ["a", "b", "c"]
