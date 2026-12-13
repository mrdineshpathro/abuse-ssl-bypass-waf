from __future__ import annotations

import pytest

from tlswaf.errors import ValidationError
from tlswaf.validation import (
    parse_target,
    sanitize_report_format,
    validate_hostname,
    validate_port,
)


def test_validate_hostname_accepts_dns_and_ip() -> None:
    assert validate_hostname("Example.COM") == "example.com"
    assert validate_hostname("127.0.0.1") == "127.0.0.1"


def test_validate_hostname_rejects_bad_input() -> None:
    with pytest.raises(ValidationError):
        validate_hostname("")
    with pytest.raises(ValidationError):
        validate_hostname("bad_host!")
    with pytest.raises(ValidationError):
        validate_hostname("-bad.example")


def test_validate_port() -> None:
    assert validate_port(443) == 443
    assert validate_port("8443") == 8443
    with pytest.raises(ValidationError):
        validate_port(0)
    with pytest.raises(ValidationError):
        validate_port(70000)


def test_parse_target_https_url() -> None:
    host, port = parse_target("https://Example.COM:8443")
    assert host == "example.com"
    assert port == 8443


def test_parse_target_host_port() -> None:
    assert parse_target("example.com:443") == ("example.com", 443)
    assert parse_target("example.com") == ("example.com", 443)


def test_parse_target_rejects_path_and_bad_scheme() -> None:
    with pytest.raises(ValidationError):
        parse_target("http://example.com")
    with pytest.raises(ValidationError):
        parse_target("https://example.com/path")
    with pytest.raises(ValidationError):
        parse_target("https://user@example.com")


def test_sanitize_report_format() -> None:
    assert sanitize_report_format("JSON") == "json"
    assert sanitize_report_format("markdown") == "md"
    assert sanitize_report_format("text") == "txt"
    with pytest.raises(ValidationError):
        sanitize_report_format("pdf")
