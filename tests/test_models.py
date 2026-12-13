from __future__ import annotations

from tlswaf.models import (
    AuditMetadata,
    ComplianceStatus,
    Finding,
    Report,
    Severity,
    utc_now_iso,
)


def test_report_summary_counts() -> None:
    report = Report(
        metadata=AuditMetadata(started_at=utc_now_iso(), finished_at=utc_now_iso()),
        target="x",
        findings=[
            Finding("1", "a", Severity.HIGH, ComplianceStatus.FAIL, "c", "d"),
            Finding("2", "b", Severity.LOW, ComplianceStatus.WARN, "c", "d"),
            Finding("3", "c", Severity.INFO, ComplianceStatus.PASS, "c", "d"),
        ],
    )
    summary = report.compute_summary()
    assert summary["total_findings"] == 3
    assert summary["overall_status"] == "fail"
    assert summary["by_severity"]["high"] == 1
    assert summary["by_status"]["pass"] == 1


def test_report_to_dict() -> None:
    report = Report(
        metadata=AuditMetadata(started_at=utc_now_iso(), finished_at=utc_now_iso()),
        target="x",
    )
    d = report.to_dict()
    assert d["target"] == "x"
    assert "summary" in d
    assert "findings" in d
