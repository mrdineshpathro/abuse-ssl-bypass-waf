from __future__ import annotations

import json
from pathlib import Path

from tlswaf.cli import EXIT_ERROR, EXIT_OK, main
from tlswaf.models import AuditMetadata, Report, utc_now_iso
from tlswaf.report import render_report


def test_cli_cert_audit_missing_target(tmp_path: Path) -> None:
    rc = main(["cert-audit", "--output-dir", str(tmp_path), "--no-color"])
    assert rc == EXIT_ERROR


def test_cli_config_audit_missing_file(tmp_path: Path) -> None:
    rc = main(["config-audit", "--output-dir", str(tmp_path), "--no-color"])
    assert rc == EXIT_ERROR


def test_cli_compare_missing_args(tmp_path: Path) -> None:
    rc = main(["compare", "--output-dir", str(tmp_path), "--no-color"])
    assert rc == EXIT_ERROR


def test_cli_validate_config_no_args() -> None:
    rc = main(["validate-config", "--no-color"])
    assert rc == EXIT_ERROR


def test_cli_cert_audit_authorized_dry_run_nonlocal(tmp_path: Path) -> None:
    out = tmp_path / "out"
    rc = main(
        [
            "cert-audit",
            "--target",
            "https://example.com",
            "--authorize",
            "--dry-run",
            "--output-dir",
            str(out),
            "--format",
            "json",
            "--no-color",
        ]
    )
    assert rc == EXIT_OK
    data = json.loads((out / "tlswaf-report.json").read_text(encoding="utf-8"))
    assert data["metadata"]["dry_run"] is True
    assert data["target"] == "example.com:443"


def test_cli_cert_audit_bad_timeout(tmp_path: Path) -> None:
    rc = main(
        [
            "cert-audit",
            "--target",
            "localhost",
            "--timeout",
            "0",
            "--dry-run",
            "--output-dir",
            str(tmp_path),
            "--no-color",
        ]
    )
    assert rc == EXIT_ERROR


def test_cli_with_app_config(tmp_path: Path, sample_waf_config: Path) -> None:
    # validate-config --config
    app_cfg = tmp_path / "app.json"
    app_cfg.write_text(json.dumps({"dry_run": True, "formats": ["json"]}), encoding="utf-8")
    rc = main(["validate-config", "--config", str(app_cfg), "--no-color"])
    assert rc == EXIT_OK

    # config-audit using app config with waf_config
    app_cfg2 = tmp_path / "app2.json"
    app_cfg2.write_text(
        json.dumps({"waf_config": str(sample_waf_config), "output_dir": str(tmp_path / "o2")}),
        encoding="utf-8",
    )
    rc = main(["config-audit", "--config", str(app_cfg2), "--no-color"])
    assert rc == EXIT_OK


def test_cli_validate_bad_app_config(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"unknown": 1}', encoding="utf-8")
    rc = main(["validate-config", "--app-config", str(bad), "--no-color"])
    assert rc == EXIT_ERROR


def test_render_empty_report() -> None:
    report = Report(
        metadata=AuditMetadata(started_at=utc_now_iso(), finished_at=utc_now_iso()),
        target="empty",
        findings=[],
        limitations=[],
    )
    report.compute_summary()
    md = render_report(report, "md")
    assert "No findings." in md
    txt = render_report(report, "txt")
    assert "No additional limitations recorded." in txt
    html = render_report(report, "html")
    assert "No findings." in html


def test_cli_compare_fail_on_warn(
    tmp_path: Path, sample_waf_config: Path, insecure_waf_config: Path
) -> None:
    rc = main(
        [
            "compare",
            "--config-file",
            str(insecure_waf_config),
            "--baseline",
            str(sample_waf_config),
            "--output-dir",
            str(tmp_path / "cmp"),
            "--fail-on",
            "warn",
            "--no-color",
        ]
    )
    # insecure config produces warnings/fails
    assert rc in (EXIT_ERROR, 2)
