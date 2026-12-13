from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from tlswaf.cert_audit import (
    _dns_name_matches,
    _extract_public_key_info,
    _extract_signature_algorithm_oid,
    _hostname_matches,
    build_ssl_context,
)
from tlswaf.config import app_config_from_dict, load_app_config
from tlswaf.doctor import doctor_exit_code, run_doctor
from tlswaf.errors import ConfigurationError, ReportError, ValidationError
from tlswaf.logging_setup import get_logger, setup_logging
from tlswaf.report import default_report_path, render_report, write_reports
from tlswaf.validation import (
    parse_target,
    sanitize_report_format,
    validate_existing_file,
    validate_file_size,
    validate_output_path,
)


def test_setup_logging_modes() -> None:
    logger = setup_logging(verbose=True)
    assert logger.level == logging.INFO
    logger = setup_logging(debug=True)
    assert logger.level == logging.DEBUG
    logger = setup_logging(quiet=True)
    assert logger.level == logging.ERROR
    logger = setup_logging()
    assert logger.level == logging.WARNING
    # redaction filter shouldn't crash
    logger = setup_logging(debug=True)
    logger.info("password=hunter2 token=abc")
    assert get_logger().name == "tlswaf"


def test_validation_more() -> None:
    assert parse_target("https://example.com") == ("example.com", 443)
    assert parse_target("[::1]:8443")[1] == 8443
    assert parse_target("127.0.0.1") == ("127.0.0.1", 443)

    with pytest.raises(ValidationError):
        parse_target("")
    with pytest.raises(ValidationError):
        parse_target("https://example.com:99999")
    with pytest.raises(ValidationError):
        parse_target("ftp://example.com")
    with pytest.raises(ValidationError):
        parse_target("https://example.com:abc")
    with pytest.raises(ValidationError):
        sanitize_report_format("pdf")
    assert sanitize_report_format("markdown") == "md"

    p = Path("/tmp/out.json")
    assert validate_output_path(p) == p
    with pytest.raises(ValidationError):
        validate_output_path("\x00bad")


def test_validate_existing_file_and_size(tmp_path: Path) -> None:
    f = tmp_path / "a.json"
    f.write_text("{}", encoding="utf-8")
    assert validate_existing_file(f) == f
    with pytest.raises(ValidationError):
        validate_existing_file(tmp_path / "missing.json")
    with pytest.raises(ValidationError):
        validate_existing_file(tmp_path)  # directory

    validate_file_size(f, max_bytes=10)
    with pytest.raises(ValidationError):
        validate_file_size(f, max_bytes=1)


def test_config_more(tmp_path: Path) -> None:
    with pytest.raises((ConfigurationError, ValidationError)):
        app_config_from_dict({"port": 99999})
    with pytest.raises(ConfigurationError):
        app_config_from_dict({"allowlist": [123]})
    with pytest.raises(ConfigurationError):
        app_config_from_dict({"output_prefix": "../bad"})
    with pytest.raises(ConfigurationError):
        app_config_from_dict({"checks": "nope"})
    with pytest.raises((ConfigurationError, ValidationError)):
        app_config_from_dict({"formats": ["json", "nope"]})
    with pytest.raises(ConfigurationError):
        app_config_from_dict({"timeout_seconds": 0})

    cfg = app_config_from_dict(
        {
            "allowlist": ["127.0.0.1", "10.0.0.0/8"],
            "allow_private_ranges": True,
            "output_dir": "/tmp/out",
            "output_prefix": "rpt",
            "ca_file": "",
            "dry_run": True,
            "waf_config": "w.json",
            "baseline_config": "b.json",
            "checks": ["cert"],
            "no_color": True,
        }
    )
    assert cfg.allow_private_ranges is True
    assert cfg.dry_run is True

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(["not", "object"]), encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_app_config(bad)


def test_report_helpers(tmp_path: Path) -> None:
    from tlswaf.models import AuditMetadata, Report, utc_now_iso

    report = Report(
        metadata=AuditMetadata(started_at=utc_now_iso(), finished_at=utc_now_iso()), target="t"
    )
    report.compute_summary()
    p = default_report_path(tmp_path, "my-report", "json")
    assert p.name == "my-report.json"

    with pytest.raises(ReportError):
        render_report(report, "pdf")

    paths = write_reports(report, formats=["json", "txt"], output_dir=tmp_path, prefix="x")
    assert len(paths) == 2


def test_doctor() -> None:
    results = run_doctor()
    assert any(r.name == "python_version" for r in results)
    code = doctor_exit_code(results)
    assert code in (0, 1)


def test_dns_name_matching() -> None:
    assert _dns_name_matches("foo.example.com", "*.example.com")
    assert not _dns_name_matches("bar.foo.example.com", "*.example.com")
    assert _dns_name_matches("example.com", "example.com")
    assert not _dns_name_matches("example.com", "*.example.com")
    assert not _dns_name_matches("example.com", "")


def test_hostname_matches() -> None:
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.com")),
    }
    assert _hostname_matches("example.com", cert)
    assert _hostname_matches("www.example.com", cert)
    assert not _hostname_matches("other.com", cert)

    cert_ip = {
        "subject": ((("commonName", "localhost"),),),
        "subjectAltName": (("IP Address", "127.0.0.1"),),
    }
    assert _hostname_matches("127.0.0.1", cert_ip)
    assert not _hostname_matches("127.0.0.2", cert_ip)

    # CN fallback when no SAN
    cert_cn = {"subject": ((("commonName", "example.com"),),)}
    assert _hostname_matches("example.com", cert_cn)


def test_build_ssl_context() -> None:
    ctx = build_ssl_context(insecure_no_verify=True)
    assert ctx.check_hostname is False
    ctx2 = build_ssl_context()
    assert ctx2.minimum_version is not None
    # hostname_is_ip case
    ctx3 = build_ssl_context(hostname_is_ip=True)
    assert ctx3.check_hostname is False


def test_version_api() -> None:
    from tlswaf import get_version

    assert get_version() == "2.0.0"


def test_main_module_version() -> None:
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-m", "tlswaf", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "2.0.0" in proc.stdout


def test_der_parsing_helpers_with_real_cert(tls_server: dict[str, object]) -> None:
    # Use the generated cert to exercise DER parsing.
    cert_path = Path(str(tls_server["cert"]))
    # Extract DER from PEM by shelling openssl (available) to make a DER file.
    import subprocess

    der_path = cert_path.with_suffix(".der")
    subprocess.run(
        ["openssl", "x509", "-in", str(cert_path), "-outform", "DER", "-out", str(der_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    der = der_path.read_bytes()
    sig = _extract_signature_algorithm_oid(der)
    assert sig  # e.g. sha256WithRSAEncryption
    key_type, key_bits = _extract_public_key_info(der)
    assert "rsa" in key_type.lower()
    assert key_bits == 2048
