"""Environment and dependency health checks."""

from __future__ import annotations

import platform
import shutil
import ssl
import sys
from dataclasses import dataclass


@dataclass(slots=True)
class CheckResult:
    """Result of a single health check."""

    name: str
    ok: bool
    detail: str
    recommendation: str = ""


def run_doctor() -> list[CheckResult]:
    """Run environment checks and return results."""
    results: list[CheckResult] = []

    # Python version
    py_ok = sys.version_info >= (3, 11)
    results.append(
        CheckResult(
            name="python_version",
            ok=py_ok,
            detail=f"{platform.python_version()} ({sys.executable})",
            recommendation="" if py_ok else "Install Python 3.11 or newer.",
        )
    )

    # ssl module / OpenSSL
    try:
        openssl = ssl.OPENSSL_VERSION
        results.append(
            CheckResult(
                name="python_ssl",
                ok=True,
                detail=openssl,
            )
        )
    except Exception as exc:
        results.append(
            CheckResult(
                name="python_ssl",
                ok=False,
                detail=f"ssl module error: {exc}",
                recommendation="Install a Python build with OpenSSL support.",
            )
        )

    # TLS versions supported by local build
    supported: list[str] = []
    for name, attr in [
        ("TLSv1.0", "TLSv1"),
        ("TLSv1.1", "TLSv1_1"),
        ("TLSv1.2", "TLSv1_2"),
        ("TLSv1.3", "TLSv1_3"),
    ]:
        if getattr(ssl.TLSVersion, attr, None) is not None:
            supported.append(name)
    results.append(
        CheckResult(
            name="tls_protocol_support",
            ok="TLSv1.2" in supported,
            detail=f"supported={supported}",
            recommendation="" if "TLSv1.2" in supported else "TLS 1.2 support is required.",
        )
    )

    # Optional tools
    for tool, hint in [
        ("openssl", "Optional: enables richer certificate inspection outside tlswaf."),
        ("curl", "Optional: not required by tlswaf v2 (legacy script only)."),
        ("sslscan", "Optional: not required by tlswaf v2 (legacy script only)."),
    ]:
        path = shutil.which(tool)
        results.append(
            CheckResult(
                name=f"tool:{tool}",
                ok=path is not None,
                detail=path or "not found",
                recommendation="" if path else hint,
            )
        )

    # Platform
    results.append(
        CheckResult(
            name="platform",
            ok=True,
            detail=f"{platform.system()} {platform.release()} ({platform.machine()})",
        )
    )

    return results


def doctor_exit_code(results: list[CheckResult]) -> int:
    """Return 0 if required checks pass, else 1."""
    required = {"python_version", "python_ssl", "tls_protocol_support"}
    for r in results:
        if r.name in required and not r.ok:
            return 1
    return 0
