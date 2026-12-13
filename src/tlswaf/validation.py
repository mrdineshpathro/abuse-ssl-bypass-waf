"""Input validation helpers."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

from tlswaf.errors import ValidationError
from tlswaf.utils import normalize_hostname

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def validate_hostname(hostname: str) -> str:
    """Validate and normalize a hostname or IP literal."""
    candidate = normalize_hostname(hostname)
    if not candidate:
        raise ValidationError("Hostname must not be empty.")
    if len(candidate) > 253:
        raise ValidationError("Hostname is too long.")
    # IP literal (v4/v6)
    try:
        ipaddress.ip_address(candidate.strip("[]"))
        return candidate.strip("[]")
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(candidate):
        raise ValidationError(f"Invalid hostname '{hostname}'. Use a DNS name or IP address.")
    return candidate


def validate_port(port: int | str) -> int:
    """Validate a TCP port number."""
    try:
        value = int(port)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"Invalid port '{port}': must be an integer.") from exc
    if value < 1 or value > 65535:
        raise ValidationError(f"Invalid port '{port}': must be between 1 and 65535.")
    return value


def parse_target(target: str, *, default_port: int = 443) -> tuple[str, int]:
    """Parse a target as host[:port] or https://host[:port].

    Returns (hostname, port). Only HTTPS targets are accepted for URL forms.
    """
    raw = target.strip()
    if not raw:
        raise ValidationError("Target must not be empty.")

    host = raw
    port = default_port

    if "://" in raw:
        parsed = urlsplit(raw)
        if parsed.scheme.lower() != "https":
            raise ValidationError(
                f"Unsupported URL scheme '{parsed.scheme}'. Only https:// targets are supported."
            )
        if not parsed.hostname:
            raise ValidationError(f"Could not parse hostname from target '{target}'.")
        if parsed.username or parsed.password:
            raise ValidationError("Target URL must not include userinfo.")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValidationError(
                "Target URL must not include a path, query, or fragment. "
                "Provide only the HTTPS host (and optional port)."
            )
        host = parsed.hostname
        try:
            port = parsed.port or default_port
        except ValueError as exc:
            raise ValidationError(f"Invalid port in target '{target}'.") from exc
    elif raw.count(":") == 1 and not raw.startswith("["):
        # host:port
        left, right = raw.rsplit(":", 1)
        if right:
            host = left
            port = validate_port(right)
    elif raw.startswith("[") and "]" in raw:
        # [::1]:443
        end = raw.index("]")
        host = raw[1:end]
        rest = raw[end + 1 :]
        if rest.startswith(":"):
            port = validate_port(rest[1:])

    return validate_hostname(host), validate_port(port)


def validate_output_path(path: str | Path) -> Path:
    """Validate a user-supplied output path."""
    candidate = Path(path)
    if not str(candidate):
        raise ValidationError("Output path must not be empty.")
    # Disallow obviously unsafe patterns; normal paths are allowed.
    if any(part == ".." for part in candidate.parts):
        # Allow .. but resolve later; do not block legitimate relative paths.
        # We only reject null bytes / empty.
        pass
    if "\x00" in str(candidate):
        raise ValidationError("Output path contains a NUL byte.")
    return candidate


def validate_existing_file(path: str | Path, *, label: str = "File") -> Path:
    """Validate that a path exists and is a file."""
    candidate = Path(path)
    if not candidate.exists():
        raise ValidationError(f"{label} not found: {candidate}")
    if not candidate.is_file():
        raise ValidationError(f"{label} is not a file: {candidate}")
    return candidate


def validate_file_size(path: Path, *, max_bytes: int = 2 * 1024 * 1024) -> None:
    """Reject unexpectedly large config files."""
    size = path.stat().st_size
    if size > max_bytes:
        raise ValidationError(
            f"File '{path}' is too large ({size} bytes). Maximum allowed is {max_bytes} bytes."
        )


def sanitize_report_format(value: str) -> str:
    """Validate a report format name."""
    fmt = value.strip().lower()
    allowed = {"json", "csv", "html", "md", "markdown", "txt", "text"}
    if fmt not in allowed:
        raise ValidationError(
            f"Unsupported report format '{value}'. Supported: json, csv, html, md, txt."
        )
    if fmt == "markdown":
        return "md"
    if fmt == "text":
        return "txt"
    return fmt
