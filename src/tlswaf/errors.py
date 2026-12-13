"""Custom exceptions for tlswaf."""

from __future__ import annotations


class TlsWafError(Exception):
    """Base exception for tlswaf."""


class ConfigurationError(TlsWafError):
    """Raised when a configuration file or option is invalid."""


class ValidationError(TlsWafError):
    """Raised when user-supplied input fails validation."""


class ScopeError(TlsWafError):
    """Raised when a target is outside the authorized scope."""


class AuditError(TlsWafError):
    """Raised when an audit cannot be completed."""


class ReportError(TlsWafError):
    """Raised when report generation fails."""


class DependencyError(TlsWafError):
    """Raised when a required dependency is unavailable."""
