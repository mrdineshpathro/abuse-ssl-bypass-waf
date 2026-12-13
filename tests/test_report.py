from __future__ import annotations

import json
from pathlib import Path

from tlswaf.models import AuditMetadata, ComplianceStatus, Finding, Report, Severity, utc_now_iso
from tlswaf.report import render_report, write_reports


def _sample_report() -> Report:
    meta = AuditMetadata(
        tool="tlswaf", version="2.0.0", started_at=utc_now_iso(), finished_at=utc_now_iso()
    )
    report = Report(
        metadata=meta,
        target="localhost:443",
        scope={"mode": "test"},
        findings=[
            Finding(
                id="TEST-001",
                title="Example pass",
                severity=Severity.INFO,
                status=ComplianceStatus.PASS,
                category="test",
                description="ok",
                evidence="evidence",
                remediation="none",
                target="localhost:443",
            ),
            Finding(
                id="TEST-002",
                title="Example fail",
                severity=Severity.HIGH,
                status=ComplianceStatus.FAIL,
                category="test",
                description="bad",
                evidence="x",
                remediation="fix it",
                target="localhost:443",
            ),
        ],
        limitations=["Test limitation."],
    )
    report.compute_summary()
    return report


def test_render_json() -> None:
    report = _sample_report()
    out = render_report(report, "json")
    data = json.loads(out)
    assert data["target"] == "localhost:443"
    assert data["summary"]["total_findings"] == 2
    assert data["summary"]["overall_status"] == "fail"


def test_render_csv() -> None:
    out = render_report(_sample_report(), "csv")
    assert "finding_id" in out.splitlines()[0]
    assert "TEST-001" in out
    assert "TEST-002" in out


def test_render_html() -> None:
    out = render_report(_sample_report(), "html")
    assert "<!doctype html>" in out.lower()
    assert "TLS/WAF Configuration Audit Report" in out
    assert "TEST-002" in out
    assert "Toggle theme" in out
    assert "filterText" in out


def test_render_markdown() -> None:
    out = render_report(_sample_report(), "md")
    assert "# TLS/WAF Configuration Audit Report" in out
    assert "TEST-001" in out
    assert "## Limitations" in out


def test_render_text() -> None:
    out = render_report(_sample_report(), "txt")
    assert "TLS/WAF CONFIGURATION AUDIT REPORT" in out
    assert "TEST-002" in out


def test_write_reports(tmp_path: Path) -> None:
    report = _sample_report()
    paths = write_reports(
        report, formats=["json", "csv", "html", "md", "txt"], output_dir=tmp_path, prefix="t"
    )
    assert len(paths) == 5
    for p in paths:
        assert p.exists()
        assert p.stat().st_size > 0
    data = json.loads((tmp_path / "t.json").read_text(encoding="utf-8"))
    assert data["summary"]["overall_status"] == "fail"
