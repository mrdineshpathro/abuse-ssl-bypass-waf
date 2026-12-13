from __future__ import annotations

from pathlib import Path

import pytest

from tlswaf.errors import ConfigurationError
from tlswaf.waf_config_audit import WafPolicyConfig, compare_configs, evaluate_waf_config


def test_load_policy_from_file(sample_waf_config: Path) -> None:
    policy = WafPolicyConfig.from_file(str(sample_waf_config))
    assert policy.name == "sample-policy"
    assert policy.tls["min_version"] == "TLSv1.2"


def test_reject_unknown_top_level_key() -> None:
    with pytest.raises(ConfigurationError, match="Unknown top-level"):
        WafPolicyConfig.from_dict({"name": "x", "bogus": {}})


def test_reject_bad_tls_version() -> None:
    with pytest.raises(ConfigurationError):
        WafPolicyConfig.from_dict({"name": "x", "tls": {"min_version": "SSLv3"}})


def test_reject_min_greater_than_max() -> None:
    with pytest.raises(ConfigurationError):
        WafPolicyConfig.from_dict(
            {"name": "x", "tls": {"min_version": "TLSv1.3", "max_version": "TLSv1.2"}}
        )


def test_evaluate_secure_config_has_no_fails(sample_waf_config: Path) -> None:
    policy = WafPolicyConfig.from_file(str(sample_waf_config))
    findings = evaluate_waf_config(policy)
    fails = [f for f in findings if f.status.value == "fail"]
    assert not fails
    assert any(f.id == "CFG-TLS-001" and f.status.value == "pass" for f in findings)


def test_evaluate_insecure_config_flags_issues(insecure_waf_config: Path) -> None:
    policy = WafPolicyConfig.from_file(str(insecure_waf_config))
    findings = evaluate_waf_config(policy)
    ids = {f.id for f in findings}
    assert "CFG-TLS-001" in ids  # weak min version
    assert "CFG-TLS-003" in ids  # legacy renegotiation
    assert "CFG-TLS-004" in ids  # weak ciphers
    assert "CFG-HDR-001" in ids  # HSTS disabled
    assert "CFG-WAF-001" in ids  # monitor mode
    assert "CFG-WAF-002" in ids  # no body inspection
    assert "CFG-WAF-003" in ids  # TRACE
    assert "CFG-WAF-004" in ids  # rate limit disabled
    assert "CFG-WAF-005" in ids  # managed rules disabled
    fails = [f for f in findings if f.status.value == "fail"]
    assert fails


def test_compare_configs_detects_differences(
    sample_waf_config: Path, insecure_waf_config: Path
) -> None:
    baseline = WafPolicyConfig.from_file(str(sample_waf_config))
    current = WafPolicyConfig.from_file(str(insecure_waf_config))
    findings = compare_configs(current, baseline)
    assert findings
    assert any("tls.min_version" in f.title or "min_version" in f.evidence for f in findings)
    assert any(f.status.value in {"fail", "warn"} for f in findings)


def test_compare_identical_configs(sample_waf_config: Path) -> None:
    a = WafPolicyConfig.from_file(str(sample_waf_config))
    b = WafPolicyConfig.from_file(str(sample_waf_config))
    findings = compare_configs(a, b)
    assert len(findings) == 1
    assert findings[0].status.value == "pass"


def test_reject_invalid_waf_mode_type() -> None:
    with pytest.raises(ConfigurationError):
        WafPolicyConfig.from_dict({"name": "x", "waf": {"mode": 123}})


def test_reject_negative_max_body_bytes() -> None:
    with pytest.raises(ConfigurationError):
        WafPolicyConfig.from_dict({"name": "x", "waf": {"max_request_body_bytes": -1}})
