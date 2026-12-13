from __future__ import annotations

import json
from pathlib import Path

import pytest

from tlswaf.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, main


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "tlswaf 2.0.0" in out


def test_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "cert-audit" in out
    assert "config-audit" in out


def test_no_command(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main([])
    assert rc == EXIT_USAGE


def test_doctor() -> None:
    rc = main(["doctor", "--no-color"])
    assert rc == EXIT_OK


def test_validate_config_ok(tmp_path: Path, sample_waf_config: Path) -> None:
    rc = main(["validate-config", "--config-file", str(sample_waf_config), "--no-color"])
    assert rc == EXIT_OK


def test_validate_config_bad(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    rc = main(["validate-config", "--config-file", str(bad), "--no-color"])
    assert rc == EXIT_ERROR


def test_config_audit_writes_reports(tmp_path: Path, sample_waf_config: Path) -> None:
    out = tmp_path / "out"
    rc = main(
        [
            "config-audit",
            "--config-file",
            str(sample_waf_config),
            "--output-dir",
            str(out),
            "--format",
            "json,md",
            "--no-color",
        ]
    )
    assert rc == EXIT_OK
    assert (out / "tlswaf-report.json").exists()
    assert (out / "tlswaf-report.md").exists()
    data = json.loads((out / "tlswaf-report.json").read_text(encoding="utf-8"))
    assert data["summary"]["total_findings"] > 0


def test_config_audit_fail_on(
    sample_waf_config: Path, insecure_waf_config: Path, tmp_path: Path
) -> None:
    # Secure config should not fail.
    rc_ok = main(
        [
            "config-audit",
            "--config-file",
            str(sample_waf_config),
            "--output-dir",
            str(tmp_path / "a"),
            "--fail-on",
            "fail",
            "--no-color",
        ]
    )
    assert rc_ok == EXIT_OK

    # Insecure config should fail.
    rc_bad = main(
        [
            "config-audit",
            "--config-file",
            str(insecure_waf_config),
            "--output-dir",
            str(tmp_path / "b"),
            "--fail-on",
            "fail",
            "--no-color",
        ]
    )
    assert rc_bad == EXIT_FINDINGS


def test_compare_configs(
    tmp_path: Path, sample_waf_config: Path, insecure_waf_config: Path
) -> None:
    out = tmp_path / "cmp"
    rc = main(
        [
            "compare",
            "--config-file",
            str(insecure_waf_config),
            "--baseline",
            str(sample_waf_config),
            "--output-dir",
            str(out),
            "--format",
            "json",
            "--no-color",
        ]
    )
    # may be EXIT_OK because default fail-on is none
    assert rc in (EXIT_OK, EXIT_FINDINGS)
    data = json.loads((out / "tlswaf-report.json").read_text(encoding="utf-8"))
    assert any(f["category"] == "config-compare" for f in data["findings"])


def test_cert_audit_dry_run(tmp_path: Path) -> None:
    out = tmp_path / "dry"
    rc = main(
        [
            "cert-audit",
            "--target",
            "localhost:443",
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


def test_cert_audit_rejects_nonlocal_without_authorize(tmp_path: Path) -> None:
    rc = main(
        [
            "cert-audit",
            "--target",
            "example.com:443",
            "--dry-run",
            "--output-dir",
            str(tmp_path / "x"),
            "--no-color",
        ]
    )
    assert rc == EXIT_ERROR


def test_cert_audit_local_server(tls_server: dict[str, object], tmp_path: Path) -> None:
    host = str(tls_server["host"])
    port = str(tls_server["port"])
    cert = str(tls_server["cert"])
    out = tmp_path / "live"
    rc = main(
        [
            "cert-audit",
            "--target",
            f"{host}:{port}",
            "--ca-file",
            cert,
            "--output-dir",
            str(out),
            "--format",
            "json,html",
            "--no-color",
        ]
    )
    assert rc == EXIT_OK
    data = json.loads((out / "tlswaf-report.json").read_text(encoding="utf-8"))
    assert data["tls"] is not None
    assert data["tls"]["certificate"] is not None
    assert data["summary"]["total_findings"] > 0
    assert (out / "tlswaf-report.html").exists()


def test_cert_audit_local_server_fail_on_fail(
    tls_server: dict[str, object], tmp_path: Path
) -> None:
    # Without trusting the CA, verification fails -> should produce FAIL findings.
    host = str(tls_server["host"])
    port = str(tls_server["port"])
    out = tmp_path / "fail"
    rc = main(
        [
            "cert-audit",
            "--target",
            f"{host}:{port}",
            "--insecure-no-verify",
            "--output-dir",
            str(out),
            "--format",
            "json",
            "--fail-on",
            "warn",
            "--no-color",
        ]
    )
    # insecure-no-verify emits a WARN finding (CERT-000) so fail-on warn should trigger
    assert rc == EXIT_FINDINGS
