"""Shared utility helpers."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

_SENSITIVE_KEY_RE = re.compile(
    r"(pass(word)?|secret|token|api[_-]?key|authorization|cookie|private[_-]?key)",
    re.IGNORECASE,
)


def is_ip_address(value: str) -> bool:
    """Return True if value is a valid IPv4/IPv6 address literal."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def is_local_host(host: str) -> bool:
    """Return True for localhost/loopback host values.

    Private/link-local ranges are NOT treated as local; use explicit scope
    controls (allowlist / --allow-private-ranges / --authorize) for them.
    """
    normalized = host.strip().lower().strip("[]")
    if normalized in {"localhost", "localhost.localdomain"}:
        return True
    try:
        ip = ipaddress.ip_address(normalized)
    except ValueError:
        return normalized.endswith(".localhost")
    return bool(ip.is_loopback)


def redact_value(key: str, value: Any) -> Any:
    """Redact sensitive values by key name."""
    if _SENSITIVE_KEY_RE.search(key):
        return "[REDACTED]"
    return value


def redact_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Return a shallow+recursive redacted copy of a mapping."""
    redacted: dict[str, Any] = {}
    for key, value in data.items():
        if isinstance(value, dict):
            redacted[key] = redact_mapping(value)
        elif isinstance(value, list):
            redacted[key] = [
                redact_mapping(item) if isinstance(item, dict) else redact_value(key, item)
                for item in value
            ]
        else:
            redacted[key] = redact_value(key, value)
    return redacted


def sha256_hex(data: bytes) -> str:
    """Return the SHA-256 hex digest for bytes."""
    return hashlib.sha256(data).hexdigest()


def ensure_parent_dir(path: Path) -> None:
    """Create the parent directory for a file path if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)


def atomic_write_text(path: Path, content: str, *, encoding: str = "utf-8") -> None:
    """Write text atomically to avoid partial files."""
    ensure_parent_dir(path)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(path)
    except Exception:
        import contextlib

        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def clamp_text(value: str, *, max_chars: int = 4000) -> str:
    """Clamp long text for evidence fields."""
    if len(value) <= max_chars:
        return value
    return value[: max_chars - 20] + "\n...[truncated]..."


def normalize_hostname(hostname: str) -> str:
    """Normalize a hostname for comparison."""
    return hostname.strip().lower().rstrip(".")


def uniq(items: Iterable[str]) -> list[str]:
    """Return unique items preserving order."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
