# Changelog

All notable changes to this project should be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-13

### Added
- New `tlswaf` Python package (src layout) with a defensive CLI.
- Certificate inspection: expiration, hostname/SAN checks, trust-chain validation
  (ordinary TLS verification), key/signature metadata (best-effort), SHA-256 fingerprint.
- TLS compliance checks: protocol version probing (local OpenSSL-supported versions),
  weak-protocol/cipher warnings, negotiated parameter reporting.
- Offline WAF/TLS policy config validation (JSON) with defensive findings.
- Config comparison (current vs baseline) with security-relevant diff findings.
- Explicit scope/authorization controls for non-local targets (`--authorize`, `--allowlist`).
- Report outputs: JSON, CSV, HTML, Markdown, plain text.
- HTML report with summary cards, severity chart, filterable findings table, and light/dark theme.
- `doctor` and `validate-config` CLI commands.
- Pytest test suite (unit, mocked-network, local TLS integration, CLI, report/config tests).
- Ruff, mypy, pytest/coverage configuration in `pyproject.toml`.
- GitHub Actions workflows (CI, CodeQL, dependency audit, release/build).
- Dependabot configuration.
- Documentation: README, AUDIT, ROADMAP, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, docs/*.
- Issue/PR templates.

### Changed
- Project reframed from a WAF-bypass proof-of-concept to a defensive TLS/WAF
  configuration auditing toolkit.
- Original script preserved under `legacy/` for historical reference (not promoted).

### Security
- No live WAF bypass/evasion/exploit payload features added.
- Network operations require explicit authorization for non-local targets.
- Input validation, safer subprocess-free core, redaction, and atomic report writes.

### Notes
- No LICENSE file was added because the original repository's license status was
  not verified. The repository owner should make an explicit licensing decision.
