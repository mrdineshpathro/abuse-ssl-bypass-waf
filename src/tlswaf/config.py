"""Configuration loading and validation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tlswaf.errors import ConfigurationError
from tlswaf.utils import redact_mapping
from tlswaf.validation import (
    parse_target,
    sanitize_report_format,
    validate_existing_file,
    validate_file_size,
    validate_hostname,
    validate_port,
)

MAX_CONFIG_BYTES = 512 * 1024


@dataclass(slots=True)
class AppConfig:
    """Runtime configuration for tlswaf."""

    target: str = ""
    port: int = 443
    authorize: bool = False
    allowlist: list[str] = field(default_factory=list)
    allow_private_ranges: bool = False
    timeout_seconds: float = 5.0
    formats: list[str] = field(default_factory=lambda: ["json"])
    output_dir: str = ""
    output_prefix: str = "tlswaf-report"
    ca_file: str = ""
    insecure_no_verify: bool = False
    dry_run: bool = False
    waf_config: str = ""
    baseline_config: str = ""
    checks: list[str] = field(default_factory=list)
    verbose: bool = False
    debug: bool = False
    quiet: bool = False
    no_color: bool = False

    def to_safe_dict(self) -> dict[str, Any]:
        """Return a redacted/safe dict representation."""
        return redact_mapping(
            {
                "target": self.target,
                "port": self.port,
                "authorize": self.authorize,
                "allowlist": list(self.allowlist),
                "allow_private_ranges": self.allow_private_ranges,
                "timeout_seconds": self.timeout_seconds,
                "formats": list(self.formats),
                "output_dir": self.output_dir,
                "output_prefix": self.output_prefix,
                "ca_file": self.ca_file,
                "insecure_no_verify": self.insecure_no_verify,
                "dry_run": self.dry_run,
                "waf_config": self.waf_config,
                "baseline_config": self.baseline_config,
                "checks": list(self.checks),
                "verbose": self.verbose,
                "debug": self.debug,
                "quiet": self.quiet,
                "no_color": self.no_color,
            }
        )


def load_json_file(path: str | Path, *, label: str = "Configuration file") -> dict[str, Any]:
    """Load and parse a JSON file."""
    file_path = validate_existing_file(path, label=label)
    validate_file_size(file_path, max_bytes=MAX_CONFIG_BYTES)
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigurationError(
            f"{label} '{file_path}' is not valid JSON: {exc.msg} (line {exc.lineno})"
        ) from exc
    except OSError as exc:
        raise ConfigurationError(f"Could not read {label.lower()} '{file_path}': {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigurationError(f"{label} '{file_path}' must contain a JSON object.")
    return data


def load_app_config(path: str | Path) -> AppConfig:
    """Load an AppConfig from a JSON file."""
    data = load_json_file(path, label="Configuration file")
    return app_config_from_dict(data, source=str(path))


def app_config_from_dict(data: dict[str, Any], *, source: str = "config") -> AppConfig:
    """Build an AppConfig from a dict with validation."""
    allowed_keys = {
        "target",
        "port",
        "authorize",
        "allowlist",
        "allow_private_ranges",
        "timeout_seconds",
        "formats",
        "output_dir",
        "output_prefix",
        "ca_file",
        "insecure_no_verify",
        "dry_run",
        "waf_config",
        "baseline_config",
        "checks",
        "verbose",
        "debug",
        "quiet",
        "no_color",
    }
    unknown = sorted(set(data.keys()) - allowed_keys)
    if unknown:
        raise ConfigurationError(
            f"Unknown key(s) in {source}: {', '.join(unknown)}. "
            f"Allowed keys: {', '.join(sorted(allowed_keys))}."
        )

    cfg = AppConfig()

    if "target" in data:
        if not isinstance(data["target"], str):
            raise ConfigurationError("config.target must be a string.")
        raw_target = data["target"].strip()
        if raw_target:
            # Store as-is; CLI/validation will parse host/port.
            # But validate hostname portion early.
            host, port = parse_target(raw_target)
            cfg.target = host
            cfg.port = port

    if "port" in data:
        cfg.port = validate_port(data["port"])

    if "authorize" in data:
        cfg.authorize = _expect_bool(data["authorize"], "config.authorize")

    if "allowlist" in data:
        cfg.allowlist = _expect_string_list(data["allowlist"], "config.allowlist")
        # Validate entries look like hostnames/IPs/CIDRs.
        for entry in cfg.allowlist:
            _validate_allowlist_entry(entry)

    if "allow_private_ranges" in data:
        cfg.allow_private_ranges = _expect_bool(
            data["allow_private_ranges"], "config.allow_private_ranges"
        )

    if "timeout_seconds" in data:
        cfg.timeout_seconds = _expect_timeout(data["timeout_seconds"])

    if "formats" in data:
        formats = _expect_string_list(data["formats"], "config.formats")
        cfg.formats = [sanitize_report_format(fmt) for fmt in formats] or ["json"]

    if "output_dir" in data:
        cfg.output_dir = _expect_string(data["output_dir"], "config.output_dir")

    if "output_prefix" in data:
        cfg.output_prefix = _expect_safe_name(data["output_prefix"], "config.output_prefix")

    if "ca_file" in data:
        cfg.ca_file = _expect_string(data["ca_file"], "config.ca_file")

    if "insecure_no_verify" in data:
        cfg.insecure_no_verify = _expect_bool(
            data["insecure_no_verify"], "config.insecure_no_verify"
        )

    if "dry_run" in data:
        cfg.dry_run = _expect_bool(data["dry_run"], "config.dry_run")

    if "waf_config" in data:
        cfg.waf_config = _expect_string(data["waf_config"], "config.waf_config")

    if "baseline_config" in data:
        cfg.baseline_config = _expect_string(data["baseline_config"], "config.baseline_config")

    if "checks" in data:
        cfg.checks = _expect_string_list(data["checks"], "config.checks")

    if "verbose" in data:
        cfg.verbose = _expect_bool(data["verbose"], "config.verbose")
    if "debug" in data:
        cfg.debug = _expect_bool(data["debug"], "config.debug")
    if "quiet" in data:
        cfg.quiet = _expect_bool(data["quiet"], "config.quiet")
    if "no_color" in data:
        cfg.no_color = _expect_bool(data["no_color"], "config.no_color")

    if cfg.quiet and (cfg.verbose or cfg.debug):
        raise ConfigurationError("config.quiet cannot be combined with verbose/debug.")

    return cfg


def _expect_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigurationError(f"{name} must be a boolean.")
    return value


def _expect_string(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ConfigurationError(f"{name} must be a string.")
    return value


def _expect_string_list(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigurationError(f"{name} must be a list of strings.")
    return [item.strip() for item in value if item.strip()]


def _expect_timeout(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigurationError("config.timeout_seconds must be a number.")
    timeout = float(value)
    if timeout <= 0 or timeout > 120:
        raise ConfigurationError("config.timeout_seconds must be > 0 and <= 120.")
    return timeout


def _expect_safe_name(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigurationError(f"{name} must be a non-empty string.")
    cleaned = value.strip()
    if not re_safe_name(cleaned):
        raise ConfigurationError(
            f"{name} contains unsafe characters. Use letters, numbers, '.', '_' or '-'."
        )
    return cleaned


def re_safe_name(value: str) -> bool:
    """Return True if value is a safe filename component."""
    import re as _re

    return bool(_re.fullmatch(r"[A-Za-z0-9._-]{1,80}", value))


def _validate_allowlist_entry(entry: str) -> None:
    """Validate an allowlist entry (hostname, IP, or CIDR)."""
    import ipaddress

    candidate = entry.strip()
    if not candidate:
        raise ConfigurationError("Allowlist entries must not be empty.")
    try:
        ipaddress.ip_network(candidate, strict=False)
        return
    except ValueError:
        pass
    try:
        validate_hostname(candidate)
    except Exception as exc:
        raise ConfigurationError(
            f"Invalid allowlist entry '{entry}': expected hostname, IP, or CIDR."
        ) from exc
