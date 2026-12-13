from __future__ import annotations

from pathlib import Path

import pytest

from tlswaf.errors import ScopeError, ValidationError
from tlswaf.scope import ScopePolicy


def test_localhost_is_allowed_by_default() -> None:
    policy = ScopePolicy()
    allowed, reason = policy.is_target_allowed("localhost", 443)
    assert allowed
    assert "local" in reason.lower()


def test_loopback_ip_is_allowed() -> None:
    policy = ScopePolicy()
    assert policy.is_target_allowed("127.0.0.1", 8443)[0]
    assert policy.is_target_allowed("::1", 443)[0]


def test_non_local_requires_authorization() -> None:
    policy = ScopePolicy()
    allowed, reason = policy.is_target_allowed("example.com", 443)
    assert not allowed
    assert "not authorized" in reason.lower()


def test_non_local_allowed_with_authorize_flag() -> None:
    policy = ScopePolicy(authorized=True)
    allowed, _ = policy.is_target_allowed("example.com", 443)
    assert allowed


def test_allowlist_allows_matching_host() -> None:
    policy = ScopePolicy(allowlist=["example.com"])
    assert policy.is_target_allowed("example.com", 443)[0]
    assert not policy.is_target_allowed("other.example", 443)[0]


def test_allowlist_cidr() -> None:
    policy = ScopePolicy(allowlist=["192.168.1.0/24"])
    assert policy.is_target_allowed("192.168.1.10", 443)[0]
    assert not policy.is_target_allowed("192.168.2.10", 443)[0]


def test_allow_private_ranges() -> None:
    policy = ScopePolicy(allow_private_ranges=True)
    assert policy.is_target_allowed("10.0.0.5", 443)[0]
    assert not policy.is_target_allowed("8.8.8.8", 443)[0]


def test_allowlist_is_restrictive_even_when_authorized_flag_set() -> None:
    # Defense in depth: an allowlist should remain restrictive.
    policy = ScopePolicy(authorized=True, allowlist=["example.com"])
    assert policy.is_target_allowed("example.com", 443)[0]
    allowed, reason = policy.is_target_allowed("other.example", 443)
    assert not allowed
    assert "allowlist" in reason.lower()


def test_enforce_raises() -> None:
    policy = ScopePolicy()
    with pytest.raises(ScopeError):
        policy.enforce("example.com", 443)


def test_from_allowlist_file(tmp_path: Path) -> None:
    p = tmp_path / "allow.txt"
    p.write_text("# comment\nexample.com\n192.168.0.0/16\n", encoding="utf-8")
    policy = ScopePolicy.from_allowlist_file(p)
    assert policy.is_target_allowed("example.com", 443)[0]
    assert policy.is_target_allowed("192.168.1.1", 443)[0]
    # Non-listed host is denied even though allowlist file loaded (allowlist is restrictive)
    assert not policy.is_target_allowed("evil.example", 443)[0]


def test_from_allowlist_file_rejects_empty(tmp_path: Path) -> None:
    p = tmp_path / "allow.txt"
    p.write_text("# only comments\n\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        ScopePolicy.from_allowlist_file(p)
