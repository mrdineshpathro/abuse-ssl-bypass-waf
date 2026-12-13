from __future__ import annotations

import pytest

from tlswaf.errors import AuditError
from tlswaf.tls_compliance import audit_tls_compliance


def test_tls_compliance_local_server(tls_server: dict[str, object]) -> None:
    host = str(tls_server["host"])
    port = int(tls_server["port"])  # type: ignore[arg-type]
    cert = str(tls_server["cert"])

    supported, _unsupported, findings = audit_tls_compliance(
        host,
        port,
        timeout=3,
        ca_file=cert,
        server_hostname="localhost",
    )

    # Our test server requires TLS 1.2+.
    assert "TLSv1.2" in supported or "TLSv1.3" in supported
    assert "TLSv1.0" not in supported
    assert "TLSv1.1" not in supported

    ids = {f.id for f in findings}
    # Should have a pass for TLSv1.2 or TLSv1.3
    assert "TLS-PROTO-TLSv12" in ids or "TLS-PROTO-TLSv13" in ids
    # Should not flag legacy as accepted
    assert not any(f.id == "TLS-PROTO-TLSv10" and f.status.value == "fail" for f in findings)
    assert not any(f.id == "TLS-PROTO-TLSv11" and f.status.value == "fail" for f in findings)


def test_tls_compliance_connection_error() -> None:
    with pytest.raises(AuditError):
        audit_tls_compliance("127.0.0.1", 1, timeout=1, insecure_no_verify=True)
