"""tlswaf — defensive TLS/WAF configuration auditing toolkit.

This package provides defensive certificate inspection, TLS configuration
compliance checks, offline WAF configuration validation, and structured
reporting. It does not implement bypass, evasion, or exploit payloads.
"""

from __future__ import annotations

__all__ = ["__version__", "get_version"]

__version__ = "2.0.0"


def get_version() -> str:
    """Return the package version string."""
    return __version__
