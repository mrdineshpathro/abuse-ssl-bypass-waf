"""Command-line interface for tlswaf."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from tlswaf import __version__
from tlswaf.cert_audit import audit_certificate
from tlswaf.config import AppConfig, load_app_config
from tlswaf.doctor import doctor_exit_code, run_doctor
from tlswaf.errors import ConfigurationError, ScopeError, TlsWafError, ValidationError
from tlswaf.logging_setup import get_logger, setup_logging
from tlswaf.models import AuditMetadata, Report, utc_now_iso
from tlswaf.report import write_reports
from tlswaf.scope import ScopePolicy
from tlswaf.tls_compliance import audit_tls_compliance
from tlswaf.validation import parse_target, sanitize_report_format, validate_existing_file
from tlswaf.waf_config_audit import WafPolicyConfig, compare_configs, evaluate_waf_config

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2
EXIT_USAGE = 64
EXIT_INTERRUPTED = 130


class _Color:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)


def _use_color(no_color_flag: bool) -> bool:
    if no_color_flag:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    return sys.stderr.isatty()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tlswaf",
        description=(
            "tlswaf — defensive TLS/WAF configuration auditing toolkit.\n\n"
            "Performs certificate inspection, TLS configuration compliance checks, "
            "offline WAF configuration validation, and structured reporting. "
            "This tool does NOT perform WAF bypass, evasion, exploit payloads, "
            "or unauthorized scanning."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"tlswaf {__version__}")

    sub = parser.add_subparsers(dest="command")

    # cert-audit
    cert = sub.add_parser(
        "cert-audit",
        help="Audit a TLS endpoint certificate/configuration (authorized targets only).",
        description=(
            "Connect to an authorized TLS endpoint, inspect its certificate, and "
            "evaluate basic TLS configuration compliance. Non-local targets require --authorize."
        ),
    )
    _add_common_args(cert)
    cert.add_argument("--target", required=False, help="Target host[:port] or https://host[:port].")
    cert.add_argument(
        "--port", type=int, default=None, help="Port (default: 443 or value from target)."
    )
    cert.add_argument(
        "--timeout", type=float, default=None, help="Network timeout in seconds (default: 5)."
    )
    cert.add_argument(
        "--authorize", action="store_true", help="Confirm you are authorized to assess the target."
    )
    cert.add_argument("--allowlist", help="Path to allowlist file (one host/CIDR per line).")
    cert.add_argument(
        "--allow-private-ranges",
        action="store_true",
        help="Allow RFC1918/loopback/link-local targets.",
    )
    cert.add_argument("--ca-file", help="Custom CA bundle (PEM) for verification.")
    cert.add_argument(
        "--insecure-no-verify",
        action="store_true",
        help="Disable certificate verification (diagnostic/local use only; reported as a warning).",
    )
    cert.add_argument(
        "--no-probe-protocols",
        action="store_true",
        help="Skip active protocol version probes (use negotiated metadata only).",
    )
    cert.add_argument(
        "--fail-on",
        choices=["none", "warn", "fail"],
        default="none",
        help="Exit with code 2 when findings at/above this status exist (default: none).",
    )

    # config-audit
    cfg = sub.add_parser(
        "config-audit",
        help="Audit an offline WAF/TLS policy config file (no network).",
    )
    _add_common_args(cfg)
    cfg.add_argument(
        "--config-file",
        "--policy",
        dest="config_file",
        required=False,
        help="Path to WAF/TLS policy JSON config.",
    )
    cfg.add_argument(
        "--fail-on",
        choices=["none", "warn", "fail"],
        default="none",
        help="Exit with code 2 when findings at/above this status exist (default: none).",
    )

    # compare
    cmp = sub.add_parser(
        "compare",
        help="Compare two offline WAF/TLS policy config files (no network).",
    )
    _add_common_args(cmp)
    cmp.add_argument(
        "--config-file",
        "--policy",
        dest="config_file",
        required=False,
        help="Current policy JSON config.",
    )
    cmp.add_argument("--baseline", required=False, help="Baseline policy JSON config.")
    cmp.add_argument(
        "--fail-on",
        choices=["none", "warn", "fail"],
        default="none",
        help="Exit with code 2 when findings at/above this status exist (default: none).",
    )

    # validate-config
    val = sub.add_parser("validate-config", help="Validate a JSON config file (app or policy).")
    _add_common_args(val)
    val.add_argument(
        "--config-file", "--policy", dest="config_file", help="Policy config to validate."
    )
    val.add_argument("--app-config", help="App config (tlswaf --config JSON) to validate.")

    # doctor
    doc = sub.add_parser("doctor", help="Check local environment and dependencies.")
    _add_common_args(doc)

    return parser


def _add_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", help="Path to app config JSON (defaults for options).")
    parser.add_argument(
        "--output-dir", help="Directory for report files (default: current directory)."
    )
    parser.add_argument(
        "--format",
        dest="formats",
        action="append",
        help=(
            "Report format: json,csv,html,md,txt. "
            "May be repeated or comma-separated (default: json)."
        ),
    )
    parser.add_argument("--output-prefix", help="Report filename prefix (default: tlswaf-report).")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Do not perform network connections; validate inputs only.",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging.")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging.")
    parser.add_argument("--quiet", action="store_true", help="Only show errors.")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output.")


def _parse_formats(values: list[str] | None, fallback: list[str]) -> list[str]:
    raw: list[str] = []
    for item in values or []:
        raw.extend(part.strip() for part in item.split(",") if part.strip())
    if not raw:
        raw = list(fallback)
    out: list[str] = []
    for fmt in raw:
        norm = sanitize_report_format(fmt)
        if norm not in out:
            out.append(norm)
    return out


def _load_base_config(args: argparse.Namespace) -> AppConfig:
    config_path = getattr(args, "config", None)
    if config_path:
        return load_app_config(config_path)
    return AppConfig()


def _merge_common(args: argparse.Namespace, cfg: AppConfig) -> AppConfig:
    # CLI overrides config file.
    if getattr(args, "output_dir", None):
        cfg.output_dir = args.output_dir
    if getattr(args, "output_prefix", None):
        cfg.output_prefix = args.output_prefix
    if getattr(args, "formats", None):
        cfg.formats = _parse_formats(args.formats, cfg.formats)
    else:
        cfg.formats = _parse_formats(None, cfg.formats)
    if getattr(args, "dry_run", False):
        cfg.dry_run = True
    if getattr(args, "verbose", False):
        cfg.verbose = True
    if getattr(args, "debug", False):
        cfg.debug = True
    if getattr(args, "quiet", False):
        cfg.quiet = True
    if getattr(args, "no_color", False):
        cfg.no_color = True
    if cfg.quiet and (cfg.verbose or cfg.debug):
        raise ConfigurationError("--quiet cannot be combined with --verbose/--debug.")
    return cfg


def _status_exit_code(report: Report, fail_on: str) -> int:
    if fail_on == "none":
        return EXIT_OK
    summary = report.summary or report.compute_summary()
    by = summary.get("by_status", {})
    fail_count = int(by.get("fail", 0))
    warn_count = int(by.get("warn", 0))
    if fail_on == "fail" and fail_count > 0:
        return EXIT_FINDINGS
    if fail_on == "warn" and (fail_count > 0 or warn_count > 0):
        return EXIT_FINDINGS
    return EXIT_OK


def _print_summary(report: Report, color: _Color) -> None:
    summary = report.summary or report.compute_summary()
    overall = str(summary.get("overall_status", "unknown")).upper()
    if overall == "PASS":
        overall_colored = color.green(overall)
    elif overall == "FAIL":
        overall_colored = color.red(overall)
    elif overall == "WARN":
        overall_colored = color.yellow(overall)
    else:
        overall_colored = color.cyan(overall)

    print(color.bold("tlswaf audit summary"))
    print(f"  Target:   {report.target}")
    print(f"  Overall:  {overall_colored}")
    print(f"  Findings: {summary.get('total_findings', 0)}")
    by_sev = summary.get("by_severity", {})
    print(
        "  Severity: "
        f"critical={by_sev.get('critical', 0)} "
        f"high={by_sev.get('high', 0)} "
        f"medium={by_sev.get('medium', 0)} "
        f"low={by_sev.get('low', 0)} "
        f"info={by_sev.get('info', 0)}"
    )


def _emit_reports(report: Report, cfg: AppConfig, color: _Color) -> list[Path]:
    out_dir = cfg.output_dir or os.getcwd()
    paths = write_reports(report, formats=cfg.formats, output_dir=out_dir, prefix=cfg.output_prefix)
    for path in paths:
        print(f"  Report:   {path}")
    return paths


def _base_report(target: str, *, dry_run: bool, scope: dict[str, Any]) -> Report:
    started = utc_now_iso()
    meta = AuditMetadata(
        tool="tlswaf",
        version=__version__,
        started_at=started,
        finished_at=started,
        duration_seconds=0.0,
        command="tlswaf",
        dry_run=dry_run,
    )
    report = Report(metadata=meta, target=target, scope=scope)
    report.limitations = [
        "This tool performs defensive configuration auditing only (no bypass/exploit payloads).",
        "Network findings depend on the target state at the time of assessment.",
        "TLS protocol probing is limited to versions supported by the local Python/OpenSSL build.",
        "Certificate metadata parsing uses stdlib-only best-effort extraction; some fields may be unavailable.",
        "Findings should be reviewed by a qualified operator before remediation.",
    ]
    return report


def _finalize_report(report: Report, started_perf: float) -> None:
    report.metadata.finished_at = utc_now_iso()
    report.metadata.duration_seconds = round(time.perf_counter() - started_perf, 3)
    report.compute_summary()


def cmd_doctor(args: argparse.Namespace) -> int:
    cfg = _merge_common(args, _load_base_config(args))
    color = _Color(_use_color(cfg.no_color))
    results = run_doctor()
    print(color.bold("tlswaf doctor"))
    for r in results:
        mark = color.green("OK") if r.ok else color.yellow("WARN")
        print(f"  [{mark}] {r.name}: {r.detail}")
        if r.recommendation:
            print(f"         {color.dim(r.recommendation)}")
    return doctor_exit_code(results)


def cmd_validate_config(args: argparse.Namespace) -> int:
    cfg = _merge_common(args, _load_base_config(args))
    color = _Color(_use_color(cfg.no_color))
    ok = True

    if args.app_config:
        try:
            loaded = load_app_config(args.app_config)
            print(color.green("OK") + f" app config: {args.app_config}")
            if cfg.verbose or cfg.debug:
                print(json.dumps(loaded.to_safe_dict(), indent=2))
        except TlsWafError as exc:
            ok = False
            print(color.red("ERROR") + f" app config: {exc}")

    if args.config_file:
        try:
            loaded_policy = WafPolicyConfig.from_file(args.config_file)
            print(
                color.green("OK")
                + f" policy config: {args.config_file} (name={loaded_policy.name})"
            )
        except TlsWafError as exc:
            ok = False
            print(color.red("ERROR") + f" policy config: {exc}")

    if not args.app_config and not args.config_file:
        # Try --config (app config) if provided.
        if getattr(args, "config", None):
            try:
                loaded = load_app_config(args.config)
                print(color.green("OK") + f" app config: {args.config}")
                if cfg.verbose or cfg.debug:
                    print(json.dumps(loaded.to_safe_dict(), indent=2))
            except TlsWafError as exc:
                ok = False
                print(color.red("ERROR") + f" app config: {exc}")
        else:
            raise ConfigurationError(
                "validate-config requires --app-config, --config-file/--policy, or --config."
            )

    return EXIT_OK if ok else EXIT_ERROR


def cmd_config_audit(args: argparse.Namespace) -> int:
    base = _load_base_config(args)
    cfg = _merge_common(args, base)
    color = _Color(_use_color(cfg.no_color))
    logger = get_logger()

    config_file = args.config_file or base.waf_config
    if not config_file:
        raise ConfigurationError(
            "config-audit requires --config-file (or config.waf_config in --config)."
        )

    policy = WafPolicyConfig.from_file(config_file)
    logger.info("Loaded policy config: %s", config_file)

    started = time.perf_counter()
    report = _base_report(
        policy.target or policy.name, dry_run=True, scope={"mode": "offline-config"}
    )
    report.findings.extend(evaluate_waf_config(policy))
    _finalize_report(report, started)

    _print_summary(report, color)
    _emit_reports(report, cfg, color)
    return _status_exit_code(report, args.fail_on)


def cmd_compare(args: argparse.Namespace) -> int:
    base = _load_base_config(args)
    cfg = _merge_common(args, base)
    color = _Color(_use_color(cfg.no_color))

    config_file = args.config_file or base.waf_config
    baseline_file = args.baseline or base.baseline_config
    if not config_file or not baseline_file:
        raise ConfigurationError(
            "compare requires --config-file and --baseline (or config values)."
        )

    current = WafPolicyConfig.from_file(config_file)
    baseline = WafPolicyConfig.from_file(baseline_file)

    started = time.perf_counter()
    report = _base_report(
        current.target or current.name,
        dry_run=True,
        scope={
            "mode": "offline-compare",
            "current": str(config_file),
            "baseline": str(baseline_file),
        },
    )
    report.findings.extend(compare_configs(current, baseline))
    # Also include current policy evaluation for context.
    report.findings.extend(evaluate_waf_config(current))
    _finalize_report(report, started)

    _print_summary(report, color)
    _emit_reports(report, cfg, color)
    return _status_exit_code(report, args.fail_on)


def cmd_cert_audit(args: argparse.Namespace) -> int:
    base = _load_base_config(args)
    cfg = _merge_common(args, base)
    logger = get_logger()
    color = _Color(_use_color(cfg.no_color))

    raw_target = args.target or cfg.target
    if not raw_target:
        raise ConfigurationError("cert-audit requires --target (or config.target).")

    host, port = parse_target(raw_target, default_port=cfg.port)
    if args.port is not None:
        port = args.port
    timeout = args.timeout if args.timeout is not None else cfg.timeout_seconds
    if timeout <= 0 or timeout > 120:
        raise ConfigurationError("--timeout must be > 0 and <= 120.")

    # Scope policy
    allowlist_path = args.allowlist
    if allowlist_path:
        policy = ScopePolicy.from_allowlist_file(allowlist_path)
        # Explicit allowlist implies authorization for listed entries.
    else:
        policy = ScopePolicy(
            authorized=bool(args.authorize or cfg.authorize),
            allowlist=list(cfg.allowlist),
            allow_private_ranges=bool(args.allow_private_ranges or cfg.allow_private_ranges),
        )
    if args.authorize or cfg.authorize:
        policy.authorized = True
    if args.allow_private_ranges or cfg.allow_private_ranges:
        policy.allow_private_ranges = True

    scope_reason = policy.enforce(host, port)
    logger.info("Scope check passed for %s:%s (%s)", host, port, scope_reason)

    ca_file = args.ca_file or cfg.ca_file
    insecure = bool(args.insecure_no_verify or cfg.insecure_no_verify)

    if ca_file:
        validate_existing_file(ca_file, label="CA file")

    started = time.perf_counter()
    report = _base_report(
        f"{host}:{port}",
        dry_run=bool(cfg.dry_run),
        scope={**policy.describe(), "target": f"{host}:{port}", "reason": scope_reason},
    )

    if cfg.dry_run:
        print(color.yellow("DRY RUN") + f" - no network connection will be made to {host}:{port}")
        print(f"  Target:    {host}:{port}")
        print(f"  Scope:     {scope_reason}")
        print(f"  CA file:   {ca_file or '(system default)'}")
        print(
            f"  Verify:    {'disabled (insecure)' if insecure else 'enabled (ordinary validation)'}"
        )
        print(f"  Timeout:   {timeout}s")
        report.limitations.append("Dry run: no network connection was attempted.")
        _finalize_report(report, started)
        _print_summary(report, color)
        _emit_reports(report, cfg, color)
        return EXIT_OK

    print(color.cyan("Auditing") + f" {host}:{port} (authorized: {scope_reason})")

    # Certificate audit
    tls_info, cert_findings = audit_certificate(
        host,
        port,
        timeout=timeout,
        ca_file=ca_file,
        insecure_no_verify=insecure,
        server_hostname=host,
    )
    report.tls = tls_info
    report.findings.extend(cert_findings)

    # TLS compliance probes
    if not args.no_probe_protocols:
        supported, unsupported, tls_findings = audit_tls_compliance(
            host,
            port,
            timeout=timeout,
            ca_file=ca_file,
            insecure_no_verify=insecure,
            server_hostname=host,
            tls_info=tls_info,
        )
        tls_info.supported_protocols = supported
        tls_info.unsupported_protocols = unsupported
        report.findings.extend(tls_findings)
    else:
        report.limitations.append("Protocol version probes were skipped (--no-probe-protocols).")

    _finalize_report(report, started)
    _print_summary(report, color)
    _emit_reports(report, cfg, color)
    return _status_exit_code(report, args.fail_on)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_USAGE

    # Set up logging early.
    # For commands that don't load config first, we still respect CLI flags.
    try:
        base_cfg = _load_base_config(args) if getattr(args, "config", None) else AppConfig()
    except TlsWafError:
        # Defer config errors to command handlers for consistent reporting.
        base_cfg = AppConfig()

    # CLI logging flags override config.
    verbose = bool(getattr(args, "verbose", False) or base_cfg.verbose)
    debug = bool(getattr(args, "debug", False) or base_cfg.debug)
    quiet = bool(getattr(args, "quiet", False) or base_cfg.quiet)
    setup_logging(verbose=verbose, debug=debug, quiet=quiet)

    try:
        if args.command == "doctor":
            return cmd_doctor(args)
        if args.command == "validate-config":
            return cmd_validate_config(args)
        if args.command == "config-audit":
            return cmd_config_audit(args)
        if args.command == "compare":
            return cmd_compare(args)
        if args.command == "cert-audit":
            return cmd_cert_audit(args)
        parser.print_help()
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_INTERRUPTED
    except (ConfigurationError, ValidationError, ScopeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except TlsWafError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
