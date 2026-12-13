from __future__ import annotations

from pathlib import Path

import pytest

from tlswaf.cert_audit import audit_certificate, fetch_tls_info
from tlswaf.errors import AuditError


def test_fetch_tls_info_self_signed_fails_verification(tls_server: dict[str, object]) -> None:
    host = str(tls_server["host"])
    port = int(tls_server["port"])  # type: ignore[arg-type]
    info = fetch_tls_info(host, port, timeout=3, server_hostname=host)
    assert info.certificate is not None
    # Self-signed should fail ordinary verification.
    assert info.certificate.verified is False
    assert info.certificate.verification_error != ""


def test_fetch_tls_info_with_ca_file_verifies(tls_server: dict[str, object]) -> None:
    host = str(tls_server["host"])
    port = int(tls_server["port"])  # type: ignore[arg-type]
    cert = Path(str(tls_server["cert"]))
    info = fetch_tls_info(host, port, timeout=3, ca_file=str(cert), server_hostname="localhost")
    assert info.certificate is not None
    # With the self-signed cert as trust anchor and hostname=localhost (SAN present), should verify.
    assert info.certificate.verified is True
    assert info.certificate.hostname_match is True
    assert info.certificate.sha256_fingerprint
    assert info.certificate.days_until_expiry is not None
    assert info.certificate.expired is False


def test_audit_certificate_returns_findings(tls_server: dict[str, object]) -> None:
    host = str(tls_server["host"])
    port = int(tls_server["port"])  # type: ignore[arg-type]
    cert = Path(str(tls_server["cert"]))
    info, findings = audit_certificate(
        host,
        port,
        timeout=3,
        ca_file=str(cert),
        server_hostname="localhost",
    )
    assert info.certificate is not None
    ids = {f.id for f in findings}
    assert "CERT-002" in ids
    assert "CERT-003" in ids
    assert "CERT-004" in ids
    assert "TLS-NEGOTIATED" in ids
    # Should be a pass for verification when using the CA
    cert2 = next(f for f in findings if f.id == "CERT-002")
    assert cert2.status.value == "pass"


def test_audit_certificate_insecure_mode_warns(tls_server: dict[str, object]) -> None:
    host = str(tls_server["host"])
    port = int(tls_server["port"])  # type: ignore[arg-type]
    _info, findings = audit_certificate(
        host,
        port,
        timeout=3,
        insecure_no_verify=True,
        server_hostname="localhost",
    )
    assert any(f.id == "CERT-000" for f in findings)
    warn = next(f for f in findings if f.id == "CERT-000")
    assert warn.status.value == "warn"


def test_fetch_tls_info_connection_error() -> None:
    # Use a port that is very likely closed.
    with pytest.raises(AuditError):
        fetch_tls_info("127.0.0.1", 1, timeout=1)
