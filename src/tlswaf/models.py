"""Data models for audit findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Severity levels for findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ComplianceStatus(StrEnum):
    """Compliance outcome for a check or overall report."""

    PASS = "pass"  # noqa: S105
    FAIL = "fail"
    WARN = "warn"
    UNKNOWN = "unknown"


@dataclass(slots=True)
class Finding:
    """A single audit finding."""

    id: str
    title: str
    severity: Severity
    status: ComplianceStatus
    category: str
    description: str
    evidence: str = ""
    remediation: str = ""
    target: str = ""
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding to a JSON-friendly dict."""
        data = asdict(self)
        data["severity"] = self.severity.value
        data["status"] = self.status.value
        return data


@dataclass(slots=True)
class CertificateInfo:
    """Normalized certificate metadata."""

    subject: dict[str, str] = field(default_factory=dict)
    issuer: dict[str, str] = field(default_factory=dict)
    serial_number: str = ""
    version: int | None = None
    not_before: str = ""
    not_after: str = ""
    days_until_expiry: int | None = None
    expired: bool | None = None
    signature_algorithm: str = ""
    public_key_type: str = ""
    public_key_bits: int | None = None
    san_dns: list[str] = field(default_factory=list)
    san_ips: list[str] = field(default_factory=list)
    sha256_fingerprint: str = ""
    verified: bool | None = None
    verification_error: str = ""
    hostname_match: bool | None = None
    raw_subject_alt_name: list[tuple[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize certificate info to a JSON-friendly dict."""
        data = asdict(self)
        # raw_subject_alt_name can contain non-JSON-native tuples; normalize.
        data["raw_subject_alt_name"] = [[kind, value] for kind, value in self.raw_subject_alt_name]
        return data


@dataclass(slots=True)
class TLSInfo:
    """Observed TLS connection metadata."""

    target: str = ""
    hostname: str = ""
    port: int = 443
    negotiated_protocol: str = ""
    negotiated_cipher: str = ""
    negotiated_cipher_bits: int | None = None
    certificate: CertificateInfo | None = None
    supported_protocols: list[str] = field(default_factory=list)
    unsupported_protocols: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize TLS info to a JSON-friendly dict."""
        return {
            "target": self.target,
            "hostname": self.hostname,
            "port": self.port,
            "negotiated_protocol": self.negotiated_protocol,
            "negotiated_cipher": self.negotiated_cipher,
            "negotiated_cipher_bits": self.negotiated_cipher_bits,
            "certificate": self.certificate.to_dict() if self.certificate else None,
            "supported_protocols": list(self.supported_protocols),
            "unsupported_protocols": list(self.unsupported_protocols),
            "errors": list(self.errors),
        }


@dataclass(slots=True)
class AuditMetadata:
    """Metadata describing an audit run."""

    tool: str = "tlswaf"
    version: str = "2.0.0"
    started_at: str = ""
    finished_at: str = ""
    duration_seconds: float = 0.0
    command: str = ""
    dry_run: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize metadata."""
        return asdict(self)


@dataclass(slots=True)
class Report:
    """Top-level audit report."""

    metadata: AuditMetadata
    target: str
    scope: dict[str, Any] = field(default_factory=dict)
    tls: TLSInfo | None = None
    findings: list[Finding] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)

    def compute_summary(self) -> dict[str, Any]:
        """Compute summary counts from findings."""
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        status_counts: dict[str, int] = {s.value: 0 for s in ComplianceStatus}
        for finding in self.findings:
            counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
            status_counts[finding.status.value] = status_counts.get(finding.status.value, 0) + 1

        overall = ComplianceStatus.PASS.value
        if status_counts.get(ComplianceStatus.FAIL.value, 0) > 0:
            overall = ComplianceStatus.FAIL.value
        elif status_counts.get(ComplianceStatus.WARN.value, 0) > 0:
            overall = ComplianceStatus.WARN.value
        elif status_counts.get(ComplianceStatus.UNKNOWN.value, 0) > 0:
            overall = ComplianceStatus.UNKNOWN.value

        self.summary = {
            "overall_status": overall,
            "total_findings": len(self.findings),
            "by_severity": counts,
            "by_status": status_counts,
        }
        return self.summary

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report to a JSON-friendly dict."""
        if not self.summary:
            self.compute_summary()
        return {
            "metadata": self.metadata.to_dict(),
            "target": self.target,
            "scope": dict(self.scope),
            "summary": dict(self.summary),
            "tls": self.tls.to_dict() if self.tls else None,
            "findings": [f.to_dict() for f in self.findings],
            "limitations": list(self.limitations),
        }


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
