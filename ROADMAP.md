# Roadmap — tlswaf (abuse-ssl-bypass-waf v2.0.0)

This roadmap tracks the modernization of `abuse-ssl-bypass-waf` into a defensive
TLS/WAF configuration auditing toolkit. Items are implemented incrementally on
the active working branch; each item should land with tests/docs and a reviewable
diff.

## Status legend
- [x] done in this modernization pass
- [ ] planned / follow-up

## v2.0.0 (this modernization)

### Phase 1 — Audit & planning
- [x] Repository audit (`AUDIT.md`)
- [x] Modernization roadmap (`ROADMAP.md`)
- [x] Preserve upstream attribution (`AUTHORS.md`, legacy headers)
- [x] Document license status (no license added; owner decision required)

### Phase 2 — Architecture / packaging
- [x] `src/` package layout (`tlswaf`)
- [x] `pyproject.toml` (PEP 621, Python >= 3.11, console entry point)
- [x] Modular boundaries: cli, config, cert_audit, tls_compliance, waf_config_audit,
      scope, logging, report, models, validation, errors, utils
- [x] Type hints and docstrings on public APIs
- [x] Legacy script preserved under `legacy/` (deprecated, not promoted)

### Phase 3 — Defensive security features
- [x] TLS certificate expiration analysis
- [x] Certificate hostname / trust-chain validation (standard library validation)
- [x] TLS protocol/cipher configuration compliance checks (local/authorized)
- [x] Weak-cryptography configuration warnings
- [x] Certificate metadata reporting
- [x] Offline WAF configuration validation (JSON/YAML-like structured rules)
- [x] Security configuration recommendations
- [x] Configuration comparison using supplied files
- [x] Local mock-server testing fixtures (self-signed certs generated in tests)
- [x] Synthetic security test fixtures
- [x] Explicit authorization/scope controls
- [x] Safe defaults, input sanitization, secure temp-file handling
- [x] Sensitive-data redaction
- [x] No live WAF evasion / bypass automation / exploit payloads / stealth / unauthorized scanning

### Phase 4 — CLI / UX
- [x] `argparse`-based CLI (no required third-party runtime deps)
- [x] Clear help menu and subcommands
- [x] `--version`
- [x] Dependency health checks (`tlswaf doctor`)
- [x] Configuration validation (`tlswaf validate-config`)
- [x] Optional colored output (auto-disabled when not a TTY / `NO_COLOR`)
- [x] Progress indicators (simple, stderr)
- [x] Verbose/debug/quiet modes
- [x] Dry-run mode for network operations
- [x] Report output selection
- [x] Configuration file support (JSON)
- [x] Clear exit codes
- [x] Graceful interruption handling
- [x] Helpful error messages

### Phase 5 — Reporting
- [x] JSON report
- [x] CSV report
- [x] HTML report (responsive, summary cards, severity chart, filterable table, light/dark)
- [x] Markdown report
- [x] Plain text report
- [x] Report metadata: summary, cert info, findings, compliance, severity, evidence,
      remediation, timestamps, tool version, limitations/false-positive warnings

### Phase 6 — Testing / QA
- [x] Pytest unit tests
- [x] Mocked network tests
- [x] Local integration tests (local TLS server fixtures)
- [x] Input validation tests
- [x] Report generation tests
- [x] Configuration parser tests
- [x] Cross-platform compatibility considerations (path/temp/line endings)
- [x] Regression tests for original bug classes
- [x] Coverage reporting configuration
- [x] Ruff linting configuration
- [x] Type checking configuration (mypy)
- [ ] Achieve/verify >= 85% coverage in CI (target; verified locally in this pass)

### Phase 7 — DevSecOps / GitHub Actions
- [x] CI workflow (lint, type, tests, coverage, multi-OS/Python matrix)
- [x] CodeQL workflow (Python)
- [x] Dependency audit workflow (pip-audit)
- [x] Package build workflow / artifact validation
- [x] Release workflow (artifacts + checksums; publish requires owner action)
- [x] Dependabot config
- [x] Pinned action SHAs
- [x] Minimum workflow permissions

### Phase 8 — Documentation
- [x] README.md (defensive scope, install/usage/config/troubleshooting/FAQ)
- [x] CONTRIBUTING.md
- [x] CODE_OF_CONDUCT.md
- [x] SECURITY.md
- [x] CHANGELOG.md
- [x] AUTHORS.md
- [x] docs/installation.md
- [x] docs/usage.md
- [x] docs/configuration.md
- [x] docs/troubleshooting.md
- [x] docs/faq.md
- [x] Issue templates + PR template
- [x] Accurate status badges (no fabricated metrics)

### Phase 9 — Release
- [x] Version 2.0.0 in package metadata
- [x] Release notes / changelog entry
- [x] Migration guide (legacy script -> tlswaf)
- [x] Build config for wheel + sdist
- [x] SBOM/checksum generation documented in release workflow
- [x] Known limitations / compatibility notes

## Follow-ups (post-v2.0.0)
- [ ] Owner confirms licensing decision and adds LICENSE file.
- [ ] Owner reviews/merges PR(s) and publishes release.
- [ ] Optional: signed releases / Sigstore provenance.
- [ ] Optional: richer TLS scanning via optional dependency (e.g. sslyze) behind an
      explicit extra; core remains stdlib-only.
- [ ] Optional: SARIF output for CI/code-scanning ingestion.
- [ ] Optional: more WAF config schemas (provider-specific) as fixtures.
- [ ] Optional: internationalization of report templates.

## Acceptance criteria per task
Every change should satisfy:
- scoped to one concern;
- has/updates tests where behavior changes;
- passes `ruff check .` and `pytest` locally;
- docs updated for user-visible behavior;
- no offensive payloads/bypass automation added;
- no secrets or personal data committed.
