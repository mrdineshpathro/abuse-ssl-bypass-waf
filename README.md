# abuse-ssl-bypass-waf (tlswaf v2.0.0)

[![CI](https://github.com/mrdineshpathro/abuse-ssl-bypass-waf/actions/workflows/ci.yml/badge.svg)](https://github.com/mrdineshpathro/abuse-ssl-bypass-waf/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-2.0.0-blue.svg)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Coverage (local)](https://img.shields.io/badge/coverage-85%25-brightgreen.svg)](#testing--quality)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS%20%7C%20Termux-lightgrey.svg)](docs/installation.md)
[![License](https://img.shields.io/badge/license-not%20specified-lightgrey.svg)](#license)

A **defensive TLS/WAF configuration auditing toolkit** for authorized assessments.

`tlswaf` inspects certificate/TLS configuration, validates offline WAF/TLS policy
files, compares configuration baselines, and generates structured reports (JSON,
CSV, HTML, Markdown, text).

> **Scope & safety:** This project is for **authorized, defensive** use only.
> It does **not** perform WAF bypass, evasion, exploit payloads, stealth
> scanning, or unauthorized target probing. Non-local network targets require
> explicit authorization (`--authorize` or an allowlist).

## What v2.0.0 provides

- Certificate audit: expiration, hostname/SAN, trust-chain validation (ordinary TLS verification), metadata/fingerprint.
- TLS compliance checks: negotiated protocol/cipher, legacy-protocol probing (limited to local OpenSSL/Python support), weak-config warnings.
- Offline WAF/TLS policy validation (JSON) with severity/status findings.
- Policy comparison (current vs baseline).
- Reports: JSON, CSV, HTML, Markdown, plain text.
- Safe defaults: explicit scope controls, input validation, redaction, atomic report writes.
- Python 3.11+ stdlib core (no third-party runtime dependencies).

## Project status

This repository was originally published as a PoC named `abuse-ssl-bypass-waf`.
Version 2.0.0 keeps that history/attribution but pivots the supported interface
to defensive auditing (`tlswaf`). The legacy script is preserved under
[`legacy/`](legacy/) for historical reference.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

```bash
tlswaf --help
tlswaf doctor
```

## Usage

### Offline policy audit (no network)

```bash
tlswaf config-audit --config-file examples/policy-good.json --format json,html,md --output-dir reports
```

### Compare current policy against baseline

```bash
tlswaf compare \
  --config-file examples/policy-bad.json \
  --baseline examples/policy-good.json \
  --format json,md --output-dir reports
```

### Authorized local certificate/TLS audit

```bash
# dry-run (no network connection)
tlswaf cert-audit --target localhost:8443 --dry-run

# local test endpoint (self-signed/local CA example)
tlswaf cert-audit --target localhost:8443 --ca-file ./local-ca.pem --format json,html --output-dir reports
```

### Authorized non-local audit

```bash
tlswaf cert-audit --target https://example.internal:443 --authorize --format json,html --output-dir reports
```

See: [docs/usage.md](docs/usage.md) and [docs/configuration.md](docs/configuration.md).

## Reports

Supported formats: `json`, `csv`, `html`, `md`, `txt`.

Reports include:
- assessment summary and overall status
- certificate/TLS metadata
- findings (severity, status, evidence, remediation)
- timestamps, tool version, scope
- limitations / false-positive notes

The HTML report is self-contained (responsive layout, summary cards, severity chart,
filterable table, light/dark theme).

## CLI overview

```text
tlswaf doctor
tlswaf validate-config --config-file policy.json
tlswaf config-audit --config-file policy.json [--format ...] [--output-dir ...]
tlswaf compare --config-file current.json --baseline baseline.json
tlswaf cert-audit --target HOST[:PORT] [--authorize|--allowlist FILE] [--dry-run]
```

Global options include `--config`, `--format`, `--output-dir`, `--output-prefix`,
`--dry-run`, `--verbose/--debug/--quiet`, and `--no-color`.

## Testing & quality

Run locally:

```bash
python -m ruff check src tests
python -m ruff format --check src tests
python -m mypy src
python -m pytest
python -m pytest --cov=tlswaf --cov-report=term-missing
```

Latest local run in this workspace (2026-12-13):
- `ruff check`: passed
- `mypy src`: passed
- `pytest`: **92 passed** (coverage **85.73%**, threshold 85%)

## Security

- Defensive use only; authorized targets only.
- No bypass/evasion/exploit payloads.
- Ordinary TLS certificate validation by default.
- See [SECURITY.md](SECURITY.md) for reporting guidance.

## Documentation

- [Installation](docs/installation.md)
- [Usage](docs/usage.md)
- [Configuration](docs/configuration.md)
- [Troubleshooting](docs/troubleshooting.md)
- [FAQ](docs/faq.md)
- [Migration guide](docs/migration.md)
- [Audit](AUDIT.md)
- [Roadmap](ROADMAP.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)

## Legacy reference

The original PoC and screenshots are preserved for historical context:
- [legacy/abuse-ssl-bypass-waf.py](legacy/abuse-ssl-bypass-waf.py)
- [legacy/README.original.md](legacy/README.original.md)

## License

No license file is currently included in this repository. The original license
status was not verified during the v2.0.0 audit, so no license was added or
changed. The repository owner should make an explicit licensing decision.

## Acknowledgments

- Original concept/PoC: LandGrey (see [AUTHORS.md](AUTHORS.md))
- Original article: [Bypassing Web-Application Firewalls by abusing SSL/TLS](https://0x09al.github.io/waf/bypass/ssl/2018/07/02/web-application-firewall-bypass.html)

## Reporting Documentation Issues

Include the relevant section and suggested correction. Never include credentials or sensitive target information.

## Documentation Contribution Checklist

- Verify commands and examples for accuracy.
- Use synthetic examples without sensitive information.
- Run `git diff --check` before submitting changes.
- Clearly describe documentation changes in pull requests.
