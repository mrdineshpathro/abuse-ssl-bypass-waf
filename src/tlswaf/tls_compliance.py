"""TLS configuration compliance checks (defensive).

This module performs limited, explicit TLS configuration checks against an
authorized target. It does not attempt WAF bypass or evasion.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass

from tlswaf.errors import AuditError
from tlswaf.models import ComplianceStatus, Finding, Severity, TLSInfo
from tlswaf.utils import is_ip_address, normalize_hostname

# Protocol versions we consider in compliance evaluation.
# We only probe versions supported by the local Python/OpenSSL build.
PROTOCOL_PROBES: list[tuple[str, ssl.TLSVersion]] = []
for _name, _attr in [
    ("TLSv1.0", "TLSv1"),
    ("TLSv1.1", "TLSv1_1"),
    ("TLSv1.2", "TLSv1_2"),
    ("TLSv1.3", "TLSv1_3"),
]:
    _ver = getattr(ssl.TLSVersion, _attr, None)
    if _ver is not None:
        PROTOCOL_PROBES.append((_name, _ver))

WEAK_PROTOCOLS = {"TLSv1.0", "TLSv1.1", "SSLv2", "SSLv3"}
RECOMMENDED_MIN_PROTOCOL = "TLSv1.2"

# Cipher name fragments that indicate weak/broken constructions.
# This is heuristic and intentionally conservative.
WEAK_CIPHER_MARKERS = (
    "NULL",
    "EXPORT",
    "DES-CBC3",  # 3DES is legacy/weak in TLS contexts
    "3DES",
    "RC4",
    "MD5",
    "anon",
    "ADH",
    "AECDH",
    "PSK-with-NULL",
)


@dataclass(slots=True)
class TLSCompliancePolicy:
    """Policy for TLS compliance evaluation."""

    min_protocol: str = "TLSv1.2"
    allow_tlsv1_2: bool = True
    allow_tlsv1_3: bool = True
    disallow_legacy_protocols: bool = True
    disallow_weak_ciphers: bool = True


def _probe_protocol(
    host: str,
    port: int,
    *,
    protocol_version: ssl.TLSVersion,
    timeout: float,
    ca_file: str,
    insecure_no_verify: bool,
    hostname: str,
) -> tuple[bool, str]:
    """Try a TLS handshake with a specific protocol version.

    Returns (accepted, detail).
    """
    host_is_ip = is_ip_address(hostname)
    if insecure_no_verify:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif ca_file:
        ctx = ssl.create_default_context(cafile=ca_file)
        if host_is_ip:
            ctx.check_hostname = False
    else:
        ctx = ssl.create_default_context()
        if host_is_ip:
            ctx.check_hostname = False

    try:
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = protocol_version
            ctx.maximum_version = protocol_version
    except (ValueError, OSError) as exc:
        return False, f"not supported by local OpenSSL/Python: {exc}"

    sni_name = None if host_is_ip else hostname
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with ctx.wrap_socket(sock, server_hostname=sni_name) as tls_sock:
                negotiated = tls_sock.version() or "unknown"
                cipher = tls_sock.cipher()
                cipher_name = cipher[0] if cipher else "unknown"
                return True, f"accepted (negotiated={negotiated}, cipher={cipher_name})"
    except ssl.SSLError as exc:
        return False, f"rejected ({exc.__class__.__name__})"
    except TimeoutError:
        return False, "timeout"
    except OSError as exc:
        return False, f"connection error ({exc.__class__.__name__})"


def audit_tls_compliance(
    host: str,
    port: int,
    *,
    timeout: float = 5.0,
    ca_file: str = "",
    insecure_no_verify: bool = False,
    server_hostname: str | None = None,
    policy: TLSCompliancePolicy | None = None,
    tls_info: TLSInfo | None = None,
) -> tuple[list[str], list[str], list[Finding]]:
    """Probe protocol support and evaluate compliance.

    Returns (supported_protocols, unsupported_protocols, findings).
    """
    policy = policy or TLSCompliancePolicy()
    hostname = normalize_hostname(server_hostname or host)
    target = f"{host}:{port}"

    supported: list[str] = []
    unsupported: list[str] = []
    probe_details: list[str] = []

    for name, version in PROTOCOL_PROBES:
        ok, detail = _probe_protocol(
            host,
            port,
            protocol_version=version,
            timeout=timeout,
            ca_file=ca_file,
            insecure_no_verify=insecure_no_verify,
            hostname=hostname,
        )
        probe_details.append(f"{name}: {detail}")
        if ok:
            supported.append(name)
        else:
            unsupported.append(name)

    # If every probe was a connection error, the target is likely unreachable.
    if probe_details and all(("connection error" in d or "timeout" in d) for d in probe_details):
        raise AuditError(
            f"Could not establish TLS connection to {host}:{port} for protocol probing. "
            f"Details: {'; '.join(probe_details)}"
        )

    findings: list[Finding] = []

    # Legacy protocol findings
    for proto in supported:
        if proto in WEAK_PROTOCOLS:
            findings.append(
                Finding(
                    id=f"TLS-PROTO-{proto.replace('.', '')}",
                    title=f"Legacy protocol accepted: {proto}",
                    severity=Severity.HIGH,
                    status=ComplianceStatus.FAIL,
                    category="tls",
                    description=(
                        f"The server accepts {proto}, which is deprecated and considered insecure."
                    ),
                    evidence=_evidence_for(proto, probe_details),
                    remediation=f"Disable {proto} and require TLS 1.2 or TLS 1.3.",
                    target=target,
                    references=["NIST SP 800-52r2", "RFC 8996 (TLS 1.0/1.1 deprecation)"],
                )
            )

    # Required modern protocol presence
    if (
        "TLSv1.2" in [n for n, _ in PROTOCOL_PROBES]
        and "TLSv1.2" not in supported
        and "TLSv1.3" not in supported
    ):
        findings.append(
            Finding(
                id="TLS-PROTO-NOMODERN",
                title="No modern TLS protocol accepted",
                severity=Severity.CRITICAL,
                status=ComplianceStatus.FAIL,
                category="tls",
                description="Neither TLS 1.2 nor TLS 1.3 was accepted during probing.",
                evidence="; ".join(probe_details),
                remediation="Enable TLS 1.2 and/or TLS 1.3.",
                target=target,
            )
        )
    else:
        if "TLSv1.2" in supported:
            findings.append(
                Finding(
                    id="TLS-PROTO-TLSv12",
                    title="TLS 1.2 accepted",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="tls",
                    description="The server accepts TLS 1.2.",
                    evidence=_evidence_for("TLSv1.2", probe_details),
                    remediation="No action required.",
                    target=target,
                )
            )
        if "TLSv1.3" in supported:
            findings.append(
                Finding(
                    id="TLS-PROTO-TLSv13",
                    title="TLS 1.3 accepted",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="tls",
                    description="The server accepts TLS 1.3.",
                    evidence=_evidence_for("TLSv1.3", probe_details),
                    remediation="No action required.",
                    target=target,
                )
            )

    # Record explicitly-rejected legacy protocols as passes (good)
    for proto in ("TLSv1.0", "TLSv1.1"):
        if proto in [n for n, _ in PROTOCOL_PROBES] and proto in unsupported:
            findings.append(
                Finding(
                    id=f"TLS-PROTO-{proto.replace('.', '')}",
                    title=f"Legacy protocol rejected: {proto}",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="tls",
                    description=f"The server did not accept {proto} during probing.",
                    evidence=_evidence_for(proto, probe_details),
                    remediation="No action required.",
                    target=target,
                )
            )

    # Negotiated cipher evaluation (from tls_info or last successful probe)
    negotiated_cipher = ""
    negotiated_bits: int | None = None
    negotiated_protocol = ""
    if tls_info:
        negotiated_cipher = tls_info.negotiated_cipher
        negotiated_bits = tls_info.negotiated_cipher_bits
        negotiated_protocol = tls_info.negotiated_protocol

    if negotiated_cipher:
        weak = _is_weak_cipher(negotiated_cipher)
        if weak:
            findings.append(
                Finding(
                    id="TLS-CIPHER-001",
                    title="Weak negotiated cipher",
                    severity=Severity.HIGH,
                    status=ComplianceStatus.FAIL,
                    category="tls",
                    description=f"The negotiated cipher '{negotiated_cipher}' appears weak.",
                    evidence=f"protocol={negotiated_protocol}; cipher={negotiated_cipher}; bits={negotiated_bits}",
                    remediation="Configure the server to prefer strong AEAD cipher suites.",
                    target=target,
                )
            )
        else:
            findings.append(
                Finding(
                    id="TLS-CIPHER-001",
                    title="Negotiated cipher recorded",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="tls",
                    description="The negotiated cipher was recorded and did not match weak-cipher heuristics.",
                    evidence=f"protocol={negotiated_protocol}; cipher={negotiated_cipher}; bits={negotiated_bits}",
                    remediation="Review server cipher policy against your baseline.",
                    target=target,
                )
            )

    if negotiated_protocol and negotiated_protocol in WEAK_PROTOCOLS:
        findings.append(
            Finding(
                id="TLS-NEGOTIATED-WEAK",
                title="Negotiated protocol is legacy",
                severity=Severity.HIGH,
                status=ComplianceStatus.FAIL,
                category="tls",
                description=f"The default negotiation selected {negotiated_protocol}.",
                evidence=f"negotiated_protocol={negotiated_protocol}",
                remediation="Disable legacy protocols and prefer TLS 1.2+.",
                target=target,
            )
        )

    # Limitation note as a finding-friendly info
    if not any(name in ("TLSv1.0", "TLSv1.1") for name, _ in PROTOCOL_PROBES):
        findings.append(
            Finding(
                id="TLS-PROBE-LIMIT",
                title="Legacy protocol probes unavailable locally",
                severity=Severity.INFO,
                status=ComplianceStatus.UNKNOWN,
                category="tls",
                description=(
                    "The local Python/OpenSSL build does not support TLS 1.0/1.1 probing. "
                    "The audit could not actively confirm whether the server accepts them."
                ),
                evidence=f"supported_probe_versions={[n for n, _ in PROTOCOL_PROBES]}",
                remediation="Run the audit on a system with legacy TLS probe support or use a dedicated scanner.",
                target=target,
            )
        )

    return supported, unsupported, findings


def _evidence_for(proto: str, details: list[str]) -> str:
    for line in details:
        if line.startswith(proto + ":"):
            return line
    return proto


def _is_weak_cipher(cipher_name: str) -> bool:
    upper = cipher_name.upper()
    return any(marker.upper() in upper for marker in WEAK_CIPHER_MARKERS)
