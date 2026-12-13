"""Authorization and scope controls.

The toolkit is defensive. Network operations are restricted to explicitly
authorized targets. Local/loopback targets are allowed for development and
testing; non-local targets require explicit authorization.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

from tlswaf.errors import ScopeError, ValidationError
from tlswaf.utils import is_local_host, normalize_hostname
from tlswaf.validation import validate_existing_file, validate_file_size


@dataclass(slots=True)
class ScopePolicy:
    """Defines which targets are authorized for assessment."""

    authorized: bool = False
    allowlist: list[str] = field(default_factory=list)
    allow_private_ranges: bool = False
    notes: list[str] = field(default_factory=list)

    @classmethod
    def from_allowlist_file(cls, path: str | Path) -> ScopePolicy:
        """Load an allowlist file (one host/CIDR per line)."""
        file_path = validate_existing_file(path, label="Allowlist file")
        validate_file_size(file_path, max_bytes=256 * 1024)
        entries: list[str] = []
        for raw_line in file_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            entries.append(line)
        if not entries:
            raise ValidationError(f"Allowlist file '{file_path}' contains no entries.")
        return cls(authorized=True, allowlist=entries, notes=[f"allowlist={file_path}"])

    def is_target_allowed(self, host: str, port: int) -> tuple[bool, str]:
        """Check whether a host:port is in scope.

        Returns (allowed, reason).
        """
        host_n = normalize_hostname(host)

        if is_local_host(host_n):
            return True, "local/loopback target allowed for defensive testing"

        if self.allowlist:
            if self._matches_allowlist(host_n):
                return True, "target matched allowlist"
            return False, (
                f"Target '{host_n}:{port}' is not in the allowlist. "
                "Add the target to the allowlist or use --authorize for an explicitly "
                "authorized one-off assessment."
            )

        if self.allow_private_ranges and self._is_private(host_n):
            return True, "private-range target allowed by policy"

        if self.authorized:
            return True, "target authorized by explicit --authorize flag"

        return False, (
            f"Target '{host_n}:{port}' is not authorized. "
            "Non-local network targets require explicit authorization: "
            "pass --authorize after confirming you have permission, "
            "or provide --allowlist with an approved target list. "
            "Use local fixtures for testing."
        )

    def enforce(self, host: str, port: int) -> str:
        """Raise ScopeError if the target is not allowed."""
        allowed, reason = self.is_target_allowed(host, port)
        if not allowed:
            raise ScopeError(reason)
        return reason

    def describe(self) -> dict[str, object]:
        """Return a JSON-safe description of the policy."""
        return {
            "authorized": self.authorized,
            "allowlist_entries": len(self.allowlist),
            "allow_private_ranges": self.allow_private_ranges,
            "notes": list(self.notes),
        }

    def _matches_allowlist(self, host: str) -> bool:
        for entry in self.allowlist:
            normalized = normalize_hostname(entry)
            if not normalized:
                continue
            if normalized == host:
                return True
            # CIDR
            try:
                network = ipaddress.ip_network(normalized, strict=False)
            except ValueError:
                continue
            try:
                ip = ipaddress.ip_address(host)
            except ValueError:
                continue
            if ip in network:
                return True
        return False

    @staticmethod
    def _is_private(host: str) -> bool:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return ip.is_private or ip.is_loopback or ip.is_link_local
