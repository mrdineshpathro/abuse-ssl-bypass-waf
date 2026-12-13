"""Offline WAF/TLS policy configuration audit (defensive).

This module validates user-supplied configuration files. It does not connect to
live WAFs or generate bypass payloads.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from tlswaf.config import load_json_file
from tlswaf.errors import ConfigurationError
from tlswaf.models import ComplianceStatus, Finding, Severity
from tlswaf.utils import clamp_text

SUPPORTED_MIN_TLS = {"TLSv1.2", "TLSv1.3"}
ALL_TLS_VERSIONS = {"TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
WEAK_CIPHER_MARKERS = ("NULL", "EXPORT", "RC4", "DES", "3DES", "MD5", "ANON", "AECDH", "ADH")
SAFE_WAF_MODES = {"block", "prevent", "deny"}
UNSAFE_WAF_MODES = {"off", "disabled", "monitor", "detect", "log", "allow"}


@dataclass(slots=True)
class WafPolicyConfig:
    """Normalized defensive WAF/TLS policy config."""

    name: str = "unnamed-policy"
    target: str = ""
    raw: dict[str, Any] = field(default_factory=dict)
    tls: dict[str, Any] = field(default_factory=dict)
    headers: dict[str, Any] = field(default_factory=dict)
    waf: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, source: str = "config") -> WafPolicyConfig:
        allowed_top = {"name", "target", "tls", "headers", "waf", "metadata"}
        unknown = sorted(set(data.keys()) - allowed_top)
        if unknown:
            raise ConfigurationError(f"Unknown top-level key(s) in {source}: {', '.join(unknown)}")

        name = data.get("name", "unnamed-policy")
        if not isinstance(name, str) or not name.strip():
            raise ConfigurationError(f"{source}: 'name' must be a non-empty string.")
        target = data.get("target", "")
        if not isinstance(target, str):
            raise ConfigurationError(f"{source}: 'target' must be a string.")

        tls = data.get("tls", {})
        headers = data.get("headers", {})
        waf = data.get("waf", {})
        for key, value in (("tls", tls), ("headers", headers), ("waf", waf)):
            if not isinstance(value, dict):
                raise ConfigurationError(f"{source}: '{key}' must be an object.")

        _validate_tls_section(tls, source)
        _validate_headers_section(headers, source)
        _validate_waf_section(waf, source)

        return cls(
            name=name.strip(),
            target=target.strip(),
            raw=data,
            tls=tls,
            headers=headers,
            waf=waf,
        )

    @classmethod
    def from_file(cls, path: str) -> WafPolicyConfig:
        data = load_json_file(path, label="WAF config file")
        return cls.from_dict(data, source=str(path))

    def to_dict_for_compare(self) -> dict[str, Any]:
        """Return the security-relevant sections for comparison."""
        return {"tls": self.tls, "headers": self.headers, "waf": self.waf}


def _validate_tls_section(tls: dict[str, Any], source: str) -> None:
    allowed = {
        "min_version",
        "max_version",
        "allow_legacy_renegotiation",
        "ciphers",
        "certificate_max_validity_days",
        "prefer_server_ciphers",
        "ocsp_stapling",
    }
    unknown = sorted(set(tls.keys()) - allowed)
    if unknown:
        raise ConfigurationError(f"{source}: unknown tls key(s): {', '.join(unknown)}")
    for key in ("min_version", "max_version"):
        if key in tls:
            val = tls[key]
            if not isinstance(val, str) or val not in ALL_TLS_VERSIONS:
                raise ConfigurationError(
                    f"{source}: tls.{key} must be one of {sorted(ALL_TLS_VERSIONS)}."
                )
    if "min_version" in tls and "max_version" in tls:
        order = ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
        if order.index(tls["min_version"]) > order.index(tls["max_version"]):
            raise ConfigurationError(
                f"{source}: tls.min_version cannot be greater than max_version."
            )
    if "ciphers" in tls:
        ciphers = tls["ciphers"]
        if not isinstance(ciphers, list) or not all(
            isinstance(c, str) and c.strip() for c in ciphers
        ):
            raise ConfigurationError(f"{source}: tls.ciphers must be a list of non-empty strings.")
    if "certificate_max_validity_days" in tls:
        val = tls["certificate_max_validity_days"]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1 or val > 3980:
            raise ConfigurationError(
                f"{source}: tls.certificate_max_validity_days must be an integer between 1 and 3980."
            )
    for key in ("allow_legacy_renegotiation", "prefer_server_ciphers", "ocsp_stapling"):
        if key in tls and not isinstance(tls[key], bool):
            raise ConfigurationError(f"{source}: tls.{key} must be a boolean.")


def _validate_headers_section(headers: dict[str, Any], source: str) -> None:
    allowed = {
        "strict_transport_security",
        "x_content_type_options",
        "x_frame_options",
        "content_security_policy",
        "referrer_policy",
        "permissions_policy",
    }
    unknown = sorted(set(headers.keys()) - allowed)
    if unknown:
        raise ConfigurationError(f"{source}: unknown headers key(s): {', '.join(unknown)}")

    hsts = headers.get("strict_transport_security")
    if hsts is not None:
        if not isinstance(hsts, dict):
            raise ConfigurationError(
                f"{source}: headers.strict_transport_security must be an object."
            )
        allowed_hsts = {"enabled", "max_age", "include_subdomains", "preload"}
        unknown_hsts = sorted(set(hsts.keys()) - allowed_hsts)
        if unknown_hsts:
            raise ConfigurationError(
                f"{source}: unknown strict_transport_security key(s): {', '.join(unknown_hsts)}"
            )
        if "enabled" in hsts and not isinstance(hsts["enabled"], bool):
            raise ConfigurationError(f"{source}: HSTS.enabled must be a boolean.")
        if "max_age" in hsts:
            ma = hsts["max_age"]
            if isinstance(ma, bool) or not isinstance(ma, int) or ma < 0:
                raise ConfigurationError(f"{source}: HSTS.max_age must be a non-negative integer.")
        for key in ("include_subdomains", "preload"):
            if key in hsts and not isinstance(hsts[key], bool):
                raise ConfigurationError(f"{source}: HSTS.{key} must be a boolean.")

    for key in (
        "x_content_type_options",
        "x_frame_options",
        "content_security_policy",
        "referrer_policy",
        "permissions_policy",
    ):
        if key in headers and not isinstance(headers[key], str):
            raise ConfigurationError(f"{source}: headers.{key} must be a string.")


def _validate_waf_section(waf: dict[str, Any], source: str) -> None:
    allowed = {
        "mode",
        "inspect_request_body",
        "inspect_response_body",
        "max_request_body_bytes",
        "allowed_methods",
        "block_on_anomaly",
        "rate_limit",
        "managed_rules",
    }
    unknown = sorted(set(waf.keys()) - allowed)
    if unknown:
        raise ConfigurationError(f"{source}: unknown waf key(s): {', '.join(unknown)}")
    if "mode" in waf:
        mode = waf["mode"]
        if not isinstance(mode, str) or not mode.strip():
            raise ConfigurationError(f"{source}: waf.mode must be a non-empty string.")
    for key in ("inspect_request_body", "inspect_response_body", "block_on_anomaly"):
        if key in waf and not isinstance(waf[key], bool):
            raise ConfigurationError(f"{source}: waf.{key} must be a boolean.")
    if "max_request_body_bytes" in waf:
        val = waf["max_request_body_bytes"]
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ConfigurationError(
                f"{source}: waf.max_request_body_bytes must be a non-negative integer."
            )
    if "allowed_methods" in waf:
        methods = waf["allowed_methods"]
        if not isinstance(methods, list) or not all(
            isinstance(m, str) and m.strip() for m in methods
        ):
            raise ConfigurationError(f"{source}: waf.allowed_methods must be a list of strings.")
    for key in ("rate_limit", "managed_rules"):
        if key in waf:
            section = waf[key]
            if not isinstance(section, dict):
                raise ConfigurationError(f"{source}: waf.{key} must be an object.")
            if "enabled" in section and not isinstance(section["enabled"], bool):
                raise ConfigurationError(f"{source}: waf.{key}.enabled must be a boolean.")
    if "rate_limit" in waf:
        rl = waf["rate_limit"]
        if "requests_per_minute" in rl:
            rpm = rl["requests_per_minute"]
            if isinstance(rpm, bool) or not isinstance(rpm, int) or rpm < 1:
                raise ConfigurationError(
                    f"{source}: waf.rate_limit.requests_per_minute must be a positive integer."
                )


def evaluate_waf_config(config: WafPolicyConfig) -> list[Finding]:
    """Evaluate a defensive WAF/TLS policy config and return findings."""
    findings: list[Finding] = []
    target = config.target or config.name

    _eval_tls(config, target, findings)
    _eval_headers(config, target, findings)
    _eval_waf(config, target, findings)

    if not findings:
        findings.append(
            Finding(
                id="CFG-000",
                title="No configuration sections to evaluate",
                severity=Severity.LOW,
                status=ComplianceStatus.UNKNOWN,
                category="config",
                description="The config file was valid but contained no tls/headers/waf sections.",
                evidence="empty sections",
                remediation="Add tls/headers/waf sections to enable policy checks.",
                target=target,
            )
        )
    return findings


def _eval_tls(config: WafPolicyConfig, target: str, findings: list[Finding]) -> None:
    tls = config.tls
    if not tls:
        return

    min_v = tls.get("min_version")
    if isinstance(min_v, str):
        if min_v in {"TLSv1.0", "TLSv1.1"}:
            findings.append(
                Finding(
                    id="CFG-TLS-001",
                    title="Minimum TLS version is too low",
                    severity=Severity.HIGH,
                    status=ComplianceStatus.FAIL,
                    category="tls-config",
                    description=f"min_version is {min_v}; legacy TLS versions are deprecated.",
                    evidence=f"min_version={min_v}",
                    remediation="Set tls.min_version to TLSv1.2 or TLSv1.3.",
                    target=target,
                    references=["RFC 8996", "NIST SP 800-52r2"],
                )
            )
        else:
            findings.append(
                Finding(
                    id="CFG-TLS-001",
                    title="Minimum TLS version is acceptable",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="tls-config",
                    description=f"min_version is {min_v}.",
                    evidence=f"min_version={min_v}",
                    remediation="No action required.",
                    target=target,
                )
            )

    max_v = tls.get("max_version")
    if isinstance(max_v, str) and max_v != "TLSv1.3":
        findings.append(
            Finding(
                id="CFG-TLS-002",
                title="Maximum TLS version does not include TLS 1.3",
                severity=Severity.LOW,
                status=ComplianceStatus.WARN,
                category="tls-config",
                description=f"max_version is {max_v}; TLS 1.3 is recommended where supported.",
                evidence=f"max_version={max_v}",
                remediation="Allow TLSv1.3 to enable modern cipher suites and protocol improvements.",
                target=target,
            )
        )

    if tls.get("allow_legacy_renegotiation") is True:
        findings.append(
            Finding(
                id="CFG-TLS-003",
                title="Legacy TLS renegotiation enabled",
                severity=Severity.MEDIUM,
                status=ComplianceStatus.FAIL,
                category="tls-config",
                description="Legacy renegotiation increases exposure to renegotiation-related risks.",
                evidence="allow_legacy_renegotiation=true",
                remediation="Disable legacy renegotiation unless required for a documented legacy dependency.",
                target=target,
            )
        )

    ciphers = tls.get("ciphers")
    if isinstance(ciphers, list) and ciphers:
        weak = [c for c in ciphers if any(m in c.upper() for m in WEAK_CIPHER_MARKERS)]
        if weak:
            findings.append(
                Finding(
                    id="CFG-TLS-004",
                    title="Weak cipher suites configured",
                    severity=Severity.HIGH,
                    status=ComplianceStatus.FAIL,
                    category="tls-config",
                    description="The cipher list contains weak or legacy cipher suites.",
                    evidence=clamp_text("weak_ciphers=" + ", ".join(weak)),
                    remediation="Remove weak ciphers and prefer AEAD suites (AES-GCM/CHACHA20-POLY1305).",
                    target=target,
                )
            )
        else:
            findings.append(
                Finding(
                    id="CFG-TLS-004",
                    title="No weak cipher markers found in configured ciphers",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="tls-config",
                    description="Configured cipher names did not match common weak-cipher markers.",
                    evidence=f"cipher_count={len(ciphers)}",
                    remediation="Continue to review cipher policy against current guidance.",
                    target=target,
                )
            )

    max_days = tls.get("certificate_max_validity_days")
    if isinstance(max_days, int) and max_days > 398:
        findings.append(
            Finding(
                id="CFG-TLS-005",
                title="Certificate validity period is long",
                severity=Severity.LOW,
                status=ComplianceStatus.WARN,
                category="tls-config",
                description=(
                    f"certificate_max_validity_days is {max_days}; modern public TLS "
                    "certificates are limited to 398 days."
                ),
                evidence=f"certificate_max_validity_days={max_days}",
                remediation="Use certificates with validity <= 398 days and automate renewal.",
                target=target,
            )
        )


def _eval_headers(config: WafPolicyConfig, target: str, findings: list[Finding]) -> None:
    headers = config.headers
    if not headers:
        return

    hsts = headers.get("strict_transport_security")
    if isinstance(hsts, dict):
        if hsts.get("enabled") is False:
            findings.append(
                Finding(
                    id="CFG-HDR-001",
                    title="HSTS is disabled",
                    severity=Severity.MEDIUM,
                    status=ComplianceStatus.FAIL,
                    category="headers",
                    description="Strict-Transport-Security is disabled.",
                    evidence="hsts.enabled=false",
                    remediation="Enable HSTS with an appropriate max-age (>= 15552000 recommended).",
                    target=target,
                )
            )
        elif hsts.get("enabled") is True:
            max_age = hsts.get("max_age")
            if isinstance(max_age, int) and max_age < 15552000:
                findings.append(
                    Finding(
                        id="CFG-HDR-001",
                        title="HSTS max-age is low",
                        severity=Severity.LOW,
                        status=ComplianceStatus.WARN,
                        category="headers",
                        description=f"HSTS max-age is {max_age} seconds; 15552000 (180 days) or more is recommended.",
                        evidence=f"hsts.max_age={max_age}",
                        remediation="Increase HSTS max-age to at least 15552000 seconds when safe.",
                        target=target,
                    )
                )
            else:
                findings.append(
                    Finding(
                        id="CFG-HDR-001",
                        title="HSTS is enabled",
                        severity=Severity.INFO,
                        status=ComplianceStatus.PASS,
                        category="headers",
                        description="HSTS is enabled.",
                        evidence=f"hsts.enabled=true; max_age={max_age}",
                        remediation="No action required.",
                        target=target,
                    )
                )

    xcto = headers.get("x_content_type_options")
    if isinstance(xcto, str):
        if xcto.lower() != "nosniff":
            findings.append(
                Finding(
                    id="CFG-HDR-002",
                    title="X-Content-Type-Options is not 'nosniff'",
                    severity=Severity.LOW,
                    status=ComplianceStatus.WARN,
                    category="headers",
                    description=f"X-Content-Type-Options is '{xcto}'.",
                    evidence=f"x_content_type_options={xcto}",
                    remediation="Set X-Content-Type-Options to 'nosniff'.",
                    target=target,
                )
            )
        else:
            findings.append(
                Finding(
                    id="CFG-HDR-002",
                    title="X-Content-Type-Options is set to nosniff",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="headers",
                    description="X-Content-Type-Options is configured correctly.",
                    evidence="x_content_type_options=nosniff",
                    remediation="No action required.",
                    target=target,
                )
            )

    xfo = headers.get("x_frame_options")
    if isinstance(xfo, str):
        if xfo.upper() not in {"DENY", "SAMEORIGIN"}:
            findings.append(
                Finding(
                    id="CFG-HDR-003",
                    title="X-Frame-Options is weak or unusual",
                    severity=Severity.LOW,
                    status=ComplianceStatus.WARN,
                    category="headers",
                    description=f"X-Frame-Options is '{xfo}'.",
                    evidence=f"x_frame_options={xfo}",
                    remediation="Use DENY or SAMEORIGIN.",
                    target=target,
                )
            )
        else:
            findings.append(
                Finding(
                    id="CFG-HDR-003",
                    title="X-Frame-Options is configured",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="headers",
                    description="X-Frame-Options is set to a restrictive value.",
                    evidence=f"x_frame_options={xfo}",
                    remediation="No action required.",
                    target=target,
                )
            )

    csp = headers.get("content_security_policy")
    if isinstance(csp, str):
        if not csp.strip():
            findings.append(
                Finding(
                    id="CFG-HDR-004",
                    title="Content-Security-Policy is empty",
                    severity=Severity.MEDIUM,
                    status=ComplianceStatus.WARN,
                    category="headers",
                    description="A CSP header is configured but empty.",
                    evidence="content_security_policy=<empty>",
                    remediation="Define a least-privilege Content-Security-Policy.",
                    target=target,
                )
            )
        elif "unsafe-inline" in csp.lower() or "unsafe-eval" in csp.lower():
            findings.append(
                Finding(
                    id="CFG-HDR-004",
                    title="Content-Security-Policy contains unsafe directives",
                    severity=Severity.MEDIUM,
                    status=ComplianceStatus.WARN,
                    category="headers",
                    description="CSP includes 'unsafe-inline' or 'unsafe-eval'.",
                    evidence=clamp_text(f"content_security_policy={csp}", max_chars=500),
                    remediation="Avoid unsafe-inline/unsafe-eval where possible; use nonces/hashes.",
                    target=target,
                )
            )
        else:
            findings.append(
                Finding(
                    id="CFG-HDR-004",
                    title="Content-Security-Policy is configured",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="headers",
                    description="A Content-Security-Policy is configured.",
                    evidence=clamp_text(f"content_security_policy={csp}", max_chars=500),
                    remediation="Review CSP against application needs.",
                    target=target,
                )
            )


def _eval_waf(config: WafPolicyConfig, target: str, findings: list[Finding]) -> None:
    waf = config.waf
    if not waf:
        return

    mode = waf.get("mode")
    if isinstance(mode, str):
        mode_l = mode.lower().strip()
        if mode_l in UNSAFE_WAF_MODES:
            findings.append(
                Finding(
                    id="CFG-WAF-001",
                    title="WAF mode is not blocking",
                    severity=Severity.HIGH,
                    status=ComplianceStatus.FAIL,
                    category="waf-config",
                    description=f"WAF mode is '{mode}'. Monitoring/log-only modes do not block attacks.",
                    evidence=f"mode={mode}",
                    remediation="Use a blocking mode (e.g., block/prevent) after validating false positives.",
                    target=target,
                )
            )
        elif mode_l in SAFE_WAF_MODES:
            findings.append(
                Finding(
                    id="CFG-WAF-001",
                    title="WAF mode is blocking",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="waf-config",
                    description=f"WAF mode is '{mode}'.",
                    evidence=f"mode={mode}",
                    remediation="No action required.",
                    target=target,
                )
            )
        else:
            findings.append(
                Finding(
                    id="CFG-WAF-001",
                    title="WAF mode is unrecognized",
                    severity=Severity.MEDIUM,
                    status=ComplianceStatus.WARN,
                    category="waf-config",
                    description=f"WAF mode '{mode}' is not recognized by this checker.",
                    evidence=f"mode={mode}",
                    remediation="Verify the mode value against your WAF vendor documentation.",
                    target=target,
                )
            )

    if waf.get("inspect_request_body") is False:
        findings.append(
            Finding(
                id="CFG-WAF-002",
                title="Request body inspection disabled",
                severity=Severity.MEDIUM,
                status=ComplianceStatus.WARN,
                category="waf-config",
                description="Request body inspection is disabled; many attacks are carried in bodies.",
                evidence="inspect_request_body=false",
                remediation="Enable request body inspection within safe size/performance limits.",
                target=target,
            )
        )
    elif waf.get("inspect_request_body") is True:
        findings.append(
            Finding(
                id="CFG-WAF-002",
                title="Request body inspection enabled",
                severity=Severity.INFO,
                status=ComplianceStatus.PASS,
                category="waf-config",
                description="Request body inspection is enabled.",
                evidence="inspect_request_body=true",
                remediation="No action required.",
                target=target,
            )
        )

    methods = waf.get("allowed_methods")
    if isinstance(methods, list):
        risky = [m for m in methods if m.upper() in {"TRACE", "TRACK", "CONNECT"}]
        if risky:
            findings.append(
                Finding(
                    id="CFG-WAF-003",
                    title="Risky HTTP methods allowed",
                    severity=Severity.MEDIUM,
                    status=ComplianceStatus.WARN,
                    category="waf-config",
                    description="Potentially risky HTTP methods are allowed.",
                    evidence="risky_methods=" + ", ".join(risky),
                    remediation="Disable TRACE/TRACK/CONNECT unless explicitly required.",
                    target=target,
                )
            )

    rl = waf.get("rate_limit")
    if isinstance(rl, dict):
        if rl.get("enabled") is False:
            findings.append(
                Finding(
                    id="CFG-WAF-004",
                    title="Rate limiting is disabled",
                    severity=Severity.MEDIUM,
                    status=ComplianceStatus.WARN,
                    category="waf-config",
                    description="Rate limiting is disabled.",
                    evidence="rate_limit.enabled=false",
                    remediation="Enable rate limiting for sensitive endpoints.",
                    target=target,
                )
            )
        elif rl.get("enabled") is True:
            findings.append(
                Finding(
                    id="CFG-WAF-004",
                    title="Rate limiting is enabled",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="waf-config",
                    description="Rate limiting is enabled.",
                    evidence=f"rate_limit.enabled=true; requests_per_minute={rl.get('requests_per_minute')}",
                    remediation="No action required.",
                    target=target,
                )
            )

    mr = waf.get("managed_rules")
    if isinstance(mr, dict):
        if mr.get("enabled") is False:
            findings.append(
                Finding(
                    id="CFG-WAF-005",
                    title="Managed rules are disabled",
                    severity=Severity.MEDIUM,
                    status=ComplianceStatus.WARN,
                    category="waf-config",
                    description="Managed rule sets are disabled.",
                    evidence="managed_rules.enabled=false",
                    remediation="Enable managed rule sets appropriate for the application.",
                    target=target,
                )
            )
        elif mr.get("enabled") is True:
            findings.append(
                Finding(
                    id="CFG-WAF-005",
                    title="Managed rules are enabled",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="waf-config",
                    description="Managed rule sets are enabled.",
                    evidence="managed_rules.enabled=true",
                    remediation="No action required.",
                    target=target,
                )
            )


def compare_configs(
    current: WafPolicyConfig,
    baseline: WafPolicyConfig,
) -> list[Finding]:
    """Compare two configs and report security-relevant differences."""
    findings: list[Finding] = []
    target = current.target or current.name

    cur = current.to_dict_for_compare()
    base = baseline.to_dict_for_compare()
    diffs = _diff_dicts(base, cur, prefix="")
    if not diffs:
        findings.append(
            Finding(
                id="CFG-CMP-000",
                title="No differences from baseline",
                severity=Severity.INFO,
                status=ComplianceStatus.PASS,
                category="config-compare",
                description="The current configuration matches the baseline.",
                evidence=f"baseline={baseline.name}; current={current.name}",
                remediation="No action required.",
                target=target,
            )
        )
        return findings

    for path, (old, new) in diffs.items():
        severity = Severity.LOW
        status = ComplianceStatus.WARN
        # Escalate known-risky changes.
        if path == "tls.min_version" and str(new) in {"TLSv1.0", "TLSv1.1"}:
            severity = Severity.HIGH
            status = ComplianceStatus.FAIL
        if path == "waf.mode" and str(new).lower() in UNSAFE_WAF_MODES:
            severity = Severity.HIGH
            status = ComplianceStatus.FAIL
        if path.endswith(".enabled") and old is True and new is False:
            severity = Severity.MEDIUM
            status = ComplianceStatus.WARN

        findings.append(
            Finding(
                id="CFG-CMP-001",
                title=f"Configuration differs: {path}",
                severity=severity,
                status=status,
                category="config-compare",
                description=f"'{path}' differs from baseline.",
                evidence=clamp_text(f"baseline={old!r}; current={new!r}", max_chars=500),
                remediation="Review the change and confirm it is intended and authorized.",
                target=target,
            )
        )

    return findings


def _diff_dicts(
    old: dict[str, Any],
    new: dict[str, Any],
    *,
    prefix: str,
) -> dict[str, tuple[Any, Any]]:
    diffs: dict[str, tuple[Any, Any]] = {}
    keys = sorted(set(old.keys()) | set(new.keys()))
    for key in keys:
        path = f"{prefix}.{key}" if prefix else key
        if key not in old:
            diffs[path] = (None, new[key])
            continue
        if key not in new:
            diffs[path] = (old[key], None)
            continue
        ov, nv = old[key], new[key]
        if isinstance(ov, dict) and isinstance(nv, dict):
            diffs.update(_diff_dicts(ov, nv, prefix=path))
        elif ov != nv:
            diffs[path] = (ov, nv)
    return diffs
