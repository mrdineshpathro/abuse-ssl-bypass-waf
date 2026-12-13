from __future__ import annotations

import json
import socket
import ssl
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _generate_self_signed_cert(tmp_path: Path) -> tuple[Path, Path]:
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    cfg = tmp_path / "openssl.cnf"
    cfg.write_text(
        """
[req]
default_bits = 2048
prompt = no
default_md = sha256
distinguished_name = dn
x509_extensions = v3_req

[dn]
CN = localhost

[v3_req]
subjectAltName = @alt_names
basicConstraints = critical,CA:TRUE
keyUsage = critical, digitalSignature, keyEncipherment, keyCertSign
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
""".strip()
        + "\n",
        encoding="utf-8",
    )
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-sha256",
        "-days",
        "30",
        "-nodes",
        "-keyout",
        str(key),
        "-out",
        str(cert),
        "-config",
        str(cfg),
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return cert, key


class _TlsServer:
    def __init__(self, cert: Path, key: Path, *, host: str = "127.0.0.1") -> None:
        self.host = host
        self.port = _free_port()
        self.cert = cert
        self.key = key
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=5):
            raise RuntimeError("TLS test server did not start")

    def stop(self) -> None:
        import contextlib

        self._stop.set()
        # Poke the server to unblock accept().
        with contextlib.suppress(OSError):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with (
                socket.create_connection((self.host, self.port), timeout=0.2) as s,
                contextlib.suppress(Exception),
                ctx.wrap_socket(s, server_hostname="localhost"),
            ):
                pass
        if self._thread:
            self._thread.join(timeout=2)

    def _run(self) -> None:
        import contextlib

        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_context.load_cert_chain(certfile=str(self.cert), keyfile=str(self.key))

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
            sock.listen(20)
            sock.settimeout(0.5)
            self._ready.set()
            while not self._stop.is_set():
                try:
                    conn, _addr = sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    tls_conn = ssl_context.wrap_socket(conn, server_side=True)
                except (ssl.SSLError, OSError):
                    with contextlib.suppress(OSError):
                        conn.close()
                    continue
                with contextlib.suppress(OSError), tls_conn:
                    tls_conn.settimeout(1)
                    tls_conn.recv(1024)
                    tls_conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


@pytest.fixture(scope="session")
def self_signed_cert(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    tmp = tmp_path_factory.mktemp("certs")
    return _generate_self_signed_cert(tmp)


@pytest.fixture()
def tls_server(self_signed_cert: tuple[Path, Path]) -> Iterator[dict[str, object]]:
    cert, key = self_signed_cert
    server = _TlsServer(cert, key)
    server.start()
    try:
        yield {
            "host": server.host,
            "port": server.port,
            "cert": cert,
            "key": key,
        }
    finally:
        server.stop()


@pytest.fixture()
def sample_waf_config(tmp_path: Path) -> Path:
    data = {
        "name": "sample-policy",
        "target": "example.internal",
        "tls": {
            "min_version": "TLSv1.2",
            "max_version": "TLSv1.3",
            "allow_legacy_renegotiation": False,
            "ciphers": ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"],
            "certificate_max_validity_days": 398,
            "prefer_server_ciphers": True,
            "ocsp_stapling": True,
        },
        "headers": {
            "strict_transport_security": {
                "enabled": True,
                "max_age": 31536000,
                "include_subdomains": True,
                "preload": False,
            },
            "x_content_type_options": "nosniff",
            "x_frame_options": "DENY",
            "content_security_policy": "default-src 'self'",
        },
        "waf": {
            "mode": "block",
            "inspect_request_body": True,
            "inspect_response_body": False,
            "max_request_body_bytes": 10485760,
            "allowed_methods": ["GET", "POST", "HEAD"],
            "block_on_anomaly": True,
            "rate_limit": {"enabled": True, "requests_per_minute": 300},
            "managed_rules": {"enabled": True},
        },
    }
    path = tmp_path / "policy.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


@pytest.fixture()
def insecure_waf_config(tmp_path: Path) -> Path:
    data = {
        "name": "insecure-policy",
        "tls": {
            "min_version": "TLSv1.0",
            "max_version": "TLSv1.2",
            "allow_legacy_renegotiation": True,
            "ciphers": ["TLS_RSA_WITH_RC4_128_MD5", "DES-CBC3-SHA"],
            "certificate_max_validity_days": 825,
        },
        "headers": {
            "strict_transport_security": {"enabled": False, "max_age": 0},
            "x_content_type_options": "nope",
            "x_frame_options": "ALLOWALL",
            "content_security_policy": "",
        },
        "waf": {
            "mode": "monitor",
            "inspect_request_body": False,
            "allowed_methods": ["GET", "POST", "TRACE"],
            "rate_limit": {"enabled": False},
            "managed_rules": {"enabled": False},
        },
    }
    path = tmp_path / "insecure.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path
