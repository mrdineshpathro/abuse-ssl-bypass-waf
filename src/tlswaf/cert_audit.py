"""Certificate inspection and validation (defensive)."""

from __future__ import annotations

import socket
import ssl
from datetime import UTC, datetime
from typing import Any

from tlswaf.errors import AuditError
from tlswaf.models import CertificateInfo, ComplianceStatus, Finding, Severity, TLSInfo
from tlswaf.utils import clamp_text, is_ip_address, normalize_hostname, sha256_hex, uniq

WEAK_SIGNATURE_ALGORITHMS = {
    "md5",
    "md2",
    "sha1",
    "sha1withrsaencryption",
    "ecdsa-with-sha1",
}

MIN_RSA_BITS = 2048
MIN_EC_BITS = 256
EXPIRY_WARN_DAYS = 30


def _name_to_dict(name: Any) -> dict[str, str]:
    """Convert ssl.getpeercert() subject/issuer structure to a flat dict."""
    result: dict[str, str] = {}
    if not isinstance(name, (tuple, list)):
        return result
    for rdn in name:
        if not isinstance(rdn, (tuple, list)):
            continue
        for item in rdn:
            if isinstance(item, (tuple, list)) and len(item) == 2 and isinstance(item[0], str):
                result[item[0]] = str(item[1])
    return result


def _parse_not_after(cert_dict: dict[str, Any]) -> datetime | None:
    value = cert_dict.get("notAfter")
    if not isinstance(value, str):
        return None
    # Format like 'Jun  1 00:00:00 2026 GMT'
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
    except ValueError:
        return None


def _parse_not_before(cert_dict: dict[str, Any]) -> datetime | None:
    value = cert_dict.get("notBefore")
    if not isinstance(value, str):
        return None
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
    except ValueError:
        return None


def _extract_sans(cert_dict: dict[str, Any]) -> tuple[list[str], list[str]]:
    dns: list[str] = []
    ips: list[str] = []
    san = cert_dict.get("subjectAltName", ())
    if not isinstance(san, (tuple, list)):
        return dns, ips
    for entry in san:
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            continue
        kind, value = entry[0], entry[1]
        if not isinstance(kind, str) or not isinstance(value, str):
            continue
        if kind.lower() == "dns":
            dns.append(value)
        elif kind.lower() in {"ip address", "ip"}:
            ips.append(value)
    return uniq(dns), uniq(ips)


def _dns_name_matches(hostname: str, pattern: str) -> bool:
    """Basic DNS hostname matching with single-label wildcard support."""
    host = normalize_hostname(hostname)
    pat = normalize_hostname(pattern)
    if not host or not pat:
        return False
    if pat == host:
        return True
    if pat.startswith("*."):
        suffix = pat[1:]  # ".example.com"
        if host.endswith(suffix) and host.count(".") == pat.count("."):
            prefix = host[: -len(suffix)]
            return bool(prefix) and "." not in prefix
    return False


def _hostname_matches(hostname: str, cert_dict: dict[str, Any]) -> bool:
    """Check hostname against certificate SAN/CN."""
    host = normalize_hostname(hostname)
    if not host:
        return False
    san_dns, san_ips = _extract_sans(cert_dict)
    if is_ip_address(host):
        return host in san_ips
    if san_dns:
        return any(_dns_name_matches(host, name) for name in san_dns)
    # Fallback to CN only when no SAN extension is present.
    subject = _name_to_dict(cert_dict.get("subject"))
    cn = subject.get("commonName", "")
    if cn:
        return _dns_name_matches(host, cn)
    return False


def _public_key_info_from_der(der: bytes) -> tuple[str, int | None, str]:
    """Best-effort extraction of public key type/size and signature algorithm from DER.

    This is a minimal DER parser (stdlib-only) for common cert shapes. It may
    return ("unknown", None, "") when parsing is not possible.
    """
    # Minimal parser: we walk the outer certificate structure.
    # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    # signatureAlgorithm is the second element of the outer sequence.
    try:
        sig_alg = _extract_signature_algorithm_oid(der)
    except Exception:
        sig_alg = ""
    try:
        key_type, key_bits = _extract_public_key_info(der)
    except Exception:
        key_type, key_bits = "unknown", None
    return key_type, key_bits, sig_alg


def _read_der_tlv(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """Return (tag, header_len, length, value_offset) for a DER TLV."""
    if offset >= len(data):
        raise ValueError("DER: unexpected end of data")
    tag = data[offset]
    if offset + 1 >= len(data):
        raise ValueError("DER: truncated length")
    length_byte = data[offset + 1]
    if length_byte < 0x80:
        return tag, 2, length_byte, offset + 2
    num_len_bytes = length_byte & 0x7F
    if num_len_bytes == 0 or offset + 2 + num_len_bytes > len(data):
        raise ValueError("DER: invalid length")
    length = int.from_bytes(data[offset + 2 : offset + 2 + num_len_bytes], "big")
    header_len = 2 + num_len_bytes
    return tag, header_len, length, offset + header_len


def _expect_tag(data: bytes, offset: int, expected_tag: int) -> tuple[int, int, int]:
    """Validate tag and return (length, value_offset, next_offset)."""
    tag, _header_len, length, value_offset = _read_der_tlv(data, offset)
    if tag != expected_tag:
        raise ValueError(f"DER: expected tag 0x{expected_tag:02x}, got 0x{tag:02x}")
    end = value_offset + length
    if end > len(data):
        raise ValueError("DER: value overruns buffer")
    return length, value_offset, end


def _decode_oid(data: bytes) -> str:
    if not data:
        return ""
    first = data[0]
    components = [str(first // 40), str(first % 40)]
    value = 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if byte & 0x80 == 0:
            components.append(str(value))
            value = 0
    return ".".join(components)


_OID_NAMES = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.2.1": "ecPublicKey",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10045.3.1.7": "prime256v1",
    "1.3.132.0.34": "secp384r1",
    "1.3.132.0.35": "secp521r1",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
}


def _oid_name(oid: str) -> str:
    return _OID_NAMES.get(oid, oid)


def _extract_signature_algorithm_oid(cert_der: bytes) -> str:
    """Extract signatureAlgorithm.algorithm OID from outer certificate."""
    # Certificate ::= SEQUENCE
    _len, cert_off, _cert_end = _expect_tag(cert_der, 0, 0x30)
    # tbsCertificate ::= SEQUENCE
    _tbs_len, _tbs_off, tbs_end = _expect_tag(cert_der, cert_off, 0x30)
    # signatureAlgorithm ::= SEQUENCE
    _sig_len, sig_off, _sig_end = _expect_tag(cert_der, tbs_end, 0x30)
    # algorithm OID
    oid_len, oid_off, _oid_end = _expect_tag(cert_der, sig_off, 0x06)
    oid = _decode_oid(cert_der[oid_off : oid_off + oid_len])
    return _oid_name(oid)


def _extract_public_key_info(cert_der: bytes) -> tuple[str, int | None]:
    """Extract public key type and bit size from tbsCertificate.subjectPublicKeyInfo."""
    _len, cert_off, _cert_end = _expect_tag(cert_der, 0, 0x30)
    _tbs_len, tbs_off, _tbs_end = _expect_tag(cert_der, cert_off, 0x30)

    pos = tbs_off
    # optional version [0] EXPLICIT
    tag, _h, _l, v_off = _read_der_tlv(cert_der, pos)
    if tag == 0xA0:
        pos = v_off + _l
    # serialNumber INTEGER
    _sn_len, _sn_off, pos = _expect_tag(cert_der, pos, 0x02)
    # signature SEQUENCE
    _sig_len, _sig_off, pos = _expect_tag(cert_der, pos, 0x30)
    # issuer SEQUENCE
    _iss_len, _iss_off, pos = _expect_tag(cert_der, pos, 0x30)
    # validity SEQUENCE
    _val_len, _val_off, pos = _expect_tag(cert_der, pos, 0x30)
    # subject SEQUENCE
    _sub_len, _sub_off, pos = _expect_tag(cert_der, pos, 0x30)
    # subjectPublicKeyInfo SEQUENCE
    _spki_len, spki_off, spki_end = _expect_tag(cert_der, pos, 0x30)

    # algorithm SEQUENCE
    _alg_len, alg_off, alg_end = _expect_tag(cert_der, spki_off, 0x30)
    # algorithm OID
    oid_len, oid_off, oid_end = _expect_tag(cert_der, alg_off, 0x06)
    key_oid = _decode_oid(cert_der[oid_off : oid_off + oid_len])
    key_type = _oid_name(key_oid)

    # curve OID for EC keys (second element of algorithm SEQUENCE)
    curve_bits = None
    if oid_end < alg_end:
        inner_tag, _ih, il, iv = _read_der_tlv(cert_der, oid_end)
        if inner_tag == 0x06:
            curve_oid = _decode_oid(cert_der[iv : iv + il])
            curve_name = _oid_name(curve_oid)
            curve_bits = {"prime256v1": 256, "secp384r1": 384, "secp521r1": 521}.get(curve_name)
            if curve_name != curve_oid:
                key_type = f"ecPublicKey ({curve_name})"

    # subjectPublicKey BIT STRING
    _bit_len, bit_off, _bit_end = _expect_tag(cert_der, alg_end, 0x03)
    if bit_off >= spki_end:
        return key_type, curve_bits

    # BIT STRING: first byte is "unused bits" count
    unused_bits = cert_der[bit_off]
    key_bytes = cert_der[bit_off + 1 : spki_end]
    if unused_bits != 0 and not key_bytes:
        return key_type, curve_bits

    if key_oid == "1.2.840.113549.1.1.1":  # rsaEncryption
        # RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        _rsa_len, rsa_off, _rsa_end = _expect_tag(key_bytes, 0, 0x30)
        mod_len, mod_off, _mod_end = _expect_tag(key_bytes, rsa_off, 0x02)
        modulus = key_bytes[mod_off : mod_off + mod_len]
        # strip leading zero used for sign
        if modulus and modulus[0] == 0:
            modulus = modulus[1:]
        return "rsaEncryption", len(modulus) * 8

    if key_oid == "1.2.840.10045.2.1":  # ecPublicKey
        # EC point length gives approximate size; prefer curve_bits.
        if curve_bits is not None:
            return key_type, curve_bits
        # Uncompressed point: 04 || X || Y
        if key_bytes and key_bytes[0] == 0x04 and len(key_bytes) > 1:
            coord_len = (len(key_bytes) - 1) // 2
            return key_type, coord_len * 8
        return key_type, None

    if key_oid in {"1.3.101.112", "1.3.101.113"}:  # Ed25519/Ed448
        bits = 256 if key_oid == "1.3.101.112" else 448
        return key_type, bits

    return key_type, None


def build_ssl_context(
    *,
    ca_file: str = "",
    insecure_no_verify: bool = False,
    hostname_is_ip: bool = False,
) -> ssl.SSLContext:
    """Create an SSL context with safe defaults.

    By default this uses ordinary certificate validation. `insecure_no_verify`
    disables verification and is intended only for local diagnostics; callers
    must surface it as a warning.

    When `hostname_is_ip` is True, hostname checking is disabled in the context
    (SNI requires a DNS name) but certificate trust validation remains enabled;
    the caller performs IP SAN matching separately.
    """
    if insecure_no_verify:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        # Still disable old protocols.
        ctx.minimum_version = getattr(ssl.TLSVersion, "TLSv1_2", ssl.TLSVersion.MINIMUM_SUPPORTED)
        return ctx

    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    ctx.minimum_version = getattr(ssl.TLSVersion, "TLSv1_2", ssl.TLSVersion.MINIMUM_SUPPORTED)
    if hostname_is_ip:
        # IP targets cannot use SNI hostname verification; keep trust validation.
        ctx.check_hostname = False
    return ctx


def fetch_tls_info(
    host: str,
    port: int,
    *,
    timeout: float = 5.0,
    ca_file: str = "",
    insecure_no_verify: bool = False,
    server_hostname: str | None = None,
) -> TLSInfo:
    """Connect to host:port and return TLS/certificate information.

    Uses ordinary certificate validation by default.
    """
    hostname = normalize_hostname(server_hostname or host)
    info = TLSInfo(target=f"{host}:{port}", hostname=hostname, port=port)

    host_is_ip = is_ip_address(hostname)
    context = build_ssl_context(
        ca_file=ca_file,
        insecure_no_verify=insecure_no_verify,
        hostname_is_ip=host_is_ip,
    )

    cert_dict: dict[str, Any] = {}
    der: bytes = b""
    verification_error = ""
    verified: bool | None = None

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # For IPs, SNI/hostname verification needs special handling.
            sni_name = None if host_is_ip else hostname
            try:
                with context.wrap_socket(sock, server_hostname=sni_name) as tls_sock:
                    info.negotiated_protocol = tls_sock.version() or ""
                    cipher = tls_sock.cipher()
                    if cipher:
                        info.negotiated_cipher = str(cipher[0])
                        info.negotiated_cipher_bits = int(cipher[2]) if len(cipher) > 2 else None
                    peercert = tls_sock.getpeercert()
                    if isinstance(peercert, dict):
                        cert_dict = peercert
                    der = tls_sock.getpeercert(binary_form=True) or b""
                    verified = None if insecure_no_verify else True
            except ssl.SSLCertVerificationError as exc:
                verification_error = str(exc)
                verified = False
                # Retry without verification ONLY to capture cert metadata for the report.
                # This is diagnostic metadata collection; the verification failure is recorded.
                info.errors.append(f"certificate verification failed: {exc}")
                cert_dict, der, proto, cipher = _fetch_unverified_metadata(
                    host, port, hostname=hostname, timeout=timeout
                )
                info.negotiated_protocol = info.negotiated_protocol or proto
                if cipher and not info.negotiated_cipher:
                    info.negotiated_cipher = str(cipher[0])
                    info.negotiated_cipher_bits = int(cipher[2]) if len(cipher) > 2 else None
            except ssl.SSLError as exc:
                # Protocol/cipher negotiation errors, etc.
                raise AuditError(f"TLS connection to {host}:{port} failed: {exc}") from exc
    except AuditError:
        raise
    except TimeoutError as exc:
        raise AuditError(f"Connection to {host}:{port} timed out after {timeout}s.") from exc
    except (OSError, socket.gaierror) as exc:
        raise AuditError(f"Could not connect to {host}:{port}: {exc}") from exc

    if not cert_dict and not der:
        # No cert available (unusual). Return what we have.
        info.errors.append("No peer certificate was returned by the server.")
        return info

    cert_info = _parse_certificate(
        cert_dict,
        der,
        hostname=hostname,
        verified=verified,
        verification_error=verification_error,
    )
    info.certificate = cert_info
    return info


def _fetch_unverified_metadata(
    host: str,
    port: int,
    *,
    hostname: str,
    timeout: float,
) -> tuple[dict[str, Any], bytes, str, tuple[Any, ...] | None]:
    """Fetch cert metadata without verification (diagnostic only)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sni_name = hostname if not is_ip_address(hostname) else None
            with ctx.wrap_socket(sock, server_hostname=sni_name) as tls_sock:
                proto = tls_sock.version() or ""
                cipher = tls_sock.cipher()
                peercert = tls_sock.getpeercert()
                cert_dict = peercert if isinstance(peercert, dict) else {}
                der = tls_sock.getpeercert(binary_form=True) or b""
                return cert_dict, der, proto, cipher
    except Exception:
        return {}, b"", "", None


def _parse_certificate(
    cert_dict: dict[str, Any],
    der: bytes,
    *,
    hostname: str,
    verified: bool | None,
    verification_error: str,
) -> CertificateInfo:
    """Build CertificateInfo from stdlib cert dict and DER bytes."""
    subject = _name_to_dict(cert_dict.get("subject"))
    issuer = _name_to_dict(cert_dict.get("issuer"))
    san_dns, san_ips = _extract_sans(cert_dict)
    raw_san = cert_dict.get("subjectAltName", ())
    raw_san_pairs: list[tuple[str, str]] = []
    if isinstance(raw_san, (tuple, list)):
        for entry in raw_san:
            if isinstance(entry, (tuple, list)) and len(entry) == 2:
                raw_san_pairs.append((str(entry[0]), str(entry[1])))

    not_before_dt = _parse_not_before(cert_dict)
    not_after_dt = _parse_not_after(cert_dict)

    now = datetime.now(UTC)
    days_until_expiry: int | None = None
    expired: bool | None = None
    if not_after_dt is not None:
        delta = not_after_dt - now
        days_until_expiry = int(delta.total_seconds() // 86400)
        expired = delta.total_seconds() <= 0

    key_type, key_bits, sig_alg = ("unknown", None, "")
    if der:
        key_type, key_bits, sig_alg = _public_key_info_from_der(der)

    hostname_match: bool | None = None
    if cert_dict and hostname and not is_ip_address(hostname):
        hostname_match = _hostname_matches(hostname, cert_dict)
    elif cert_dict and hostname and is_ip_address(hostname):
        # check IP SAN
        hostname_match = hostname in san_ips

    fingerprint = sha256_hex(der) if der else ""
    serial = str(cert_dict.get("serialNumber", ""))
    version = cert_dict.get("version")
    ver_int = int(version) if isinstance(version, int) else None

    return CertificateInfo(
        subject=subject,
        issuer=issuer,
        serial_number=serial,
        version=ver_int,
        not_before=not_before_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        if not_before_dt
        else str(cert_dict.get("notBefore", "")),
        not_after=not_after_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        if not_after_dt
        else str(cert_dict.get("notAfter", "")),
        days_until_expiry=days_until_expiry,
        expired=expired,
        signature_algorithm=sig_alg,
        public_key_type=key_type,
        public_key_bits=key_bits,
        san_dns=san_dns,
        san_ips=san_ips,
        sha256_fingerprint=fingerprint,
        verified=verified,
        verification_error=verification_error,
        hostname_match=hostname_match,
        raw_subject_alt_name=raw_san_pairs,
    )


def evaluate_certificate(info: TLSInfo) -> list[Finding]:
    """Evaluate certificate/TLS metadata and return findings."""
    findings: list[Finding] = []
    target = info.target
    cert = info.certificate

    if cert is None:
        findings.append(
            Finding(
                id="CERT-001",
                title="No peer certificate observed",
                severity=Severity.HIGH,
                status=ComplianceStatus.FAIL,
                category="certificate",
                description="The TLS endpoint did not provide a peer certificate.",
                evidence=clamp_text("; ".join(info.errors) or "no certificate"),
                remediation="Ensure the service presents a valid X.509 certificate.",
                target=target,
            )
        )
        return findings

    # Verification / trust chain
    if cert.verified is False:
        findings.append(
            Finding(
                id="CERT-002",
                title="Certificate verification failed",
                severity=Severity.HIGH,
                status=ComplianceStatus.FAIL,
                category="certificate",
                description=(
                    "The certificate could not be verified using ordinary system trust "
                    "validation. This may indicate a self-signed certificate, an incomplete "
                    "chain, an unknown CA, or a mismatched hostname."
                ),
                evidence=clamp_text(cert.verification_error or "verification failed"),
                remediation=(
                    "Install a certificate issued by a trusted CA, serve the full chain, "
                    "and ensure the hostname matches the certificate."
                ),
                target=target,
                references=["NIST SP 800-52r2 (TLS guidance)"],
            )
        )
    elif cert.verified is True:
        findings.append(
            Finding(
                id="CERT-002",
                title="Certificate verification succeeded",
                severity=Severity.INFO,
                status=ComplianceStatus.PASS,
                category="certificate",
                description="The certificate was verified using ordinary system trust validation.",
                evidence="verification=ok",
                remediation="No action required.",
                target=target,
            )
        )

    # Hostname match
    if cert.hostname_match is False:
        findings.append(
            Finding(
                id="CERT-003",
                title="Hostname does not match certificate",
                severity=Severity.HIGH,
                status=ComplianceStatus.FAIL,
                category="certificate",
                description="The target hostname does not match the certificate SAN/CN.",
                evidence=clamp_text(
                    f"hostname={info.hostname}; san_dns={cert.san_dns}; san_ips={cert.san_ips}; "
                    f"cn={cert.subject.get('commonName', '')}"
                ),
                remediation="Issue a certificate that includes the target hostname in SAN.",
                target=target,
            )
        )
    elif cert.hostname_match is True:
        findings.append(
            Finding(
                id="CERT-003",
                title="Hostname matches certificate",
                severity=Severity.INFO,
                status=ComplianceStatus.PASS,
                category="certificate",
                description="The target hostname matches the certificate SAN/CN.",
                evidence=f"hostname={info.hostname}",
                remediation="No action required.",
                target=target,
            )
        )

    # Expiry
    if cert.expired is True:
        findings.append(
            Finding(
                id="CERT-004",
                title="Certificate is expired",
                severity=Severity.CRITICAL,
                status=ComplianceStatus.FAIL,
                category="certificate",
                description="The certificate has expired.",
                evidence=f"not_after={cert.not_after}; days_until_expiry={cert.days_until_expiry}",
                remediation="Replace the certificate immediately with a valid, non-expired certificate.",
                target=target,
            )
        )
    elif cert.days_until_expiry is not None and cert.days_until_expiry <= EXPIRY_WARN_DAYS:
        findings.append(
            Finding(
                id="CERT-004",
                title="Certificate expires soon",
                severity=Severity.MEDIUM,
                status=ComplianceStatus.WARN,
                category="certificate",
                description=(
                    f"The certificate expires in {cert.days_until_expiry} day(s) "
                    f"(threshold: {EXPIRY_WARN_DAYS} days)."
                ),
                evidence=f"not_after={cert.not_after}; days_until_expiry={cert.days_until_expiry}",
                remediation="Renew the certificate before expiration and automate renewal.",
                target=target,
            )
        )
    elif cert.days_until_expiry is not None:
        findings.append(
            Finding(
                id="CERT-004",
                title="Certificate is not expired",
                severity=Severity.INFO,
                status=ComplianceStatus.PASS,
                category="certificate",
                description="The certificate is within its validity period.",
                evidence=f"not_after={cert.not_after}; days_until_expiry={cert.days_until_expiry}",
                remediation="Monitor expiration and automate renewal.",
                target=target,
            )
        )
    else:
        findings.append(
            Finding(
                id="CERT-004",
                title="Certificate expiration could not be determined",
                severity=Severity.LOW,
                status=ComplianceStatus.UNKNOWN,
                category="certificate",
                description="The certificate expiration date could not be parsed.",
                evidence=f"not_after_raw={cert.not_after}",
                remediation="Verify the certificate validity period manually.",
                target=target,
            )
        )

    # Public key strength
    if cert.public_key_bits is not None and cert.public_key_type:
        kt = cert.public_key_type.lower()
        weak = False
        reason = ""
        if "rsa" in kt and cert.public_key_bits < MIN_RSA_BITS:
            weak = True
            reason = (
                f"RSA key is {cert.public_key_bits} bits (minimum recommended: {MIN_RSA_BITS})."
            )
        elif ("ec" in kt or "prime" in kt or "secp" in kt) and cert.public_key_bits < MIN_EC_BITS:
            weak = True
            reason = f"EC key is {cert.public_key_bits} bits (minimum recommended: {MIN_EC_BITS})."
        if weak:
            findings.append(
                Finding(
                    id="CERT-005",
                    title="Weak certificate public key",
                    severity=Severity.HIGH,
                    status=ComplianceStatus.FAIL,
                    category="certificate",
                    description=reason,
                    evidence=f"key_type={cert.public_key_type}; key_bits={cert.public_key_bits}",
                    remediation="Use an RSA key >= 2048 bits or an EC key >= 256 bits.",
                    target=target,
                )
            )
        else:
            findings.append(
                Finding(
                    id="CERT-005",
                    title="Certificate public key strength is acceptable",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="certificate",
                    description="The public key size meets minimum defensive recommendations.",
                    evidence=f"key_type={cert.public_key_type}; key_bits={cert.public_key_bits}",
                    remediation="No action required.",
                    target=target,
                )
            )
    else:
        findings.append(
            Finding(
                id="CERT-005",
                title="Certificate public key details unavailable",
                severity=Severity.INFO,
                status=ComplianceStatus.UNKNOWN,
                category="certificate",
                description=(
                    "Public key type/size could not be determined from stdlib-only parsing. "
                    "This is a limitation, not a confirmed weakness."
                ),
                evidence=f"key_type={cert.public_key_type}; key_bits={cert.public_key_bits}",
                remediation="Inspect the certificate with OpenSSL or a dedicated TLS scanner for full details.",
                target=target,
            )
        )

    # Signature algorithm
    sig = cert.signature_algorithm.strip()
    if sig:
        sig_lower = sig.lower()
        weak_sig = any(
            sig_lower == bad or sig_lower.endswith(bad) for bad in WEAK_SIGNATURE_ALGORITHMS
        )
        if (
            weak_sig
            or "md5" in sig_lower
            or ("sha1" in sig_lower and sig_lower.split("with")[0].strip("-") == "sha1")
        ):
            findings.append(
                Finding(
                    id="CERT-006",
                    title="Weak certificate signature algorithm",
                    severity=Severity.HIGH,
                    status=ComplianceStatus.FAIL,
                    category="certificate",
                    description=f"The certificate uses a weak signature algorithm: {sig}.",
                    evidence=f"signature_algorithm={sig}",
                    remediation="Use a certificate signed with SHA-256 (or stronger) signatures.",
                    target=target,
                )
            )
        else:
            findings.append(
                Finding(
                    id="CERT-006",
                    title="Certificate signature algorithm recorded",
                    severity=Severity.INFO,
                    status=ComplianceStatus.PASS,
                    category="certificate",
                    description="The certificate signature algorithm was recorded.",
                    evidence=f"signature_algorithm={sig}",
                    remediation="No action required.",
                    target=target,
                )
            )
    else:
        findings.append(
            Finding(
                id="CERT-006",
                title="Certificate signature algorithm unavailable",
                severity=Severity.INFO,
                status=ComplianceStatus.UNKNOWN,
                category="certificate",
                description=(
                    "Signature algorithm could not be determined from stdlib-only parsing. "
                    "This is a limitation, not a confirmed weakness."
                ),
                evidence="signature_algorithm=",
                remediation="Inspect the certificate with OpenSSL for full details.",
                target=target,
            )
        )

    # SAN presence
    if cert.san_dns or cert.san_ips:
        findings.append(
            Finding(
                id="CERT-007",
                title="Subject Alternative Name extension present",
                severity=Severity.INFO,
                status=ComplianceStatus.PASS,
                category="certificate",
                description="The certificate includes a SAN extension.",
                evidence=clamp_text(f"san_dns={cert.san_dns}; san_ips={cert.san_ips}"),
                remediation="No action required.",
                target=target,
            )
        )
    else:
        findings.append(
            Finding(
                id="CERT-007",
                title="Subject Alternative Name extension missing",
                severity=Severity.MEDIUM,
                status=ComplianceStatus.WARN,
                category="certificate",
                description="The certificate does not include SAN entries; modern clients require SAN.",
                evidence="san_dns=[]; san_ips=[]",
                remediation="Issue a certificate with appropriate SAN entries.",
                target=target,
            )
        )

    return findings


def audit_certificate(
    host: str,
    port: int,
    *,
    timeout: float = 5.0,
    ca_file: str = "",
    insecure_no_verify: bool = False,
    server_hostname: str | None = None,
) -> tuple[TLSInfo, list[Finding]]:
    """Perform a certificate audit and return (tls_info, findings)."""
    info = fetch_tls_info(
        host,
        port,
        timeout=timeout,
        ca_file=ca_file,
        insecure_no_verify=insecure_no_verify,
        server_hostname=server_hostname,
    )
    findings = evaluate_certificate(info)

    if insecure_no_verify:
        findings.insert(
            0,
            Finding(
                id="CERT-000",
                title="Certificate verification was disabled",
                severity=Severity.MEDIUM,
                status=ComplianceStatus.WARN,
                category="certificate",
                description=(
                    "The audit ran with certificate verification disabled (--insecure-no-verify). "
                    "Trust-chain and hostname validation results are not authoritative."
                ),
                evidence="insecure_no_verify=true",
                remediation=(
                    "Re-run with ordinary certificate validation (default) for a trustworthy result. "
                    "Use --insecure-no-verify only for local diagnostics."
                ),
                target=info.target,
            ),
        )

    # Metadata finding (informational)
    if info.certificate:
        cert = info.certificate
        findings.append(
            Finding(
                id="CERT-INFO",
                title="Certificate metadata captured",
                severity=Severity.INFO,
                status=ComplianceStatus.PASS,
                category="certificate",
                description="Certificate metadata was captured for reporting.",
                evidence=clamp_text(
                    f"subject={cert.subject}; issuer={cert.issuer}; serial={cert.serial_number}; "
                    f"not_before={cert.not_before}; not_after={cert.not_after}; "
                    f"sha256_fingerprint={cert.sha256_fingerprint}"
                ),
                remediation="No action required.",
                target=info.target,
            )
        )

    # Negotiated TLS info
    if info.negotiated_protocol or info.negotiated_cipher:
        findings.append(
            Finding(
                id="TLS-NEGOTIATED",
                title="Negotiated TLS parameters captured",
                severity=Severity.INFO,
                status=ComplianceStatus.PASS,
                category="tls",
                description="The negotiated TLS protocol and cipher were recorded.",
                evidence=(
                    f"protocol={info.negotiated_protocol}; cipher={info.negotiated_cipher}; "
                    f"cipher_bits={info.negotiated_cipher_bits}"
                ),
                remediation="No action required.",
                target=info.target,
            )
        )

    return info, findings
