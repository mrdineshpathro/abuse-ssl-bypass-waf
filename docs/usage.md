# Usage

`tlswaf` is a defensive TLS/WAF configuration auditing toolkit. It does **not**
perform WAF bypass, evasion, exploit payloads, or unauthorized scanning.

## Commands

```bash
tlswaf --help
tlswaf --version
tlswaf doctor
tlswaf validate-config --config-file examples/policy-good.json
tlswaf config-audit --config-file examples/policy-good.json --format json,html,md
tlswaf compare --config-file examples/policy-bad.json --baseline examples/policy-good.json
tlswaf cert-audit --target localhost:8443 --dry-run
```

## Offline config audit

```bash
tlswaf config-audit --config-file examples/policy-good.json --output-dir reports --format json,html
```

## Compare configs

```bash
tlswaf compare \
  --config-file examples/policy-bad.json \
  --baseline examples/policy-good.json \
  --output-dir reports \
  --format json,md,txt
```

## Certificate/TLS audit (authorized targets)

Local/loopback targets are allowed for defensive testing:

```bash
tlswaf cert-audit --target localhost:8443 --insecure-no-verify --output-dir reports
```

Non-local targets require explicit authorization:

```bash
tlswaf cert-audit --target https://example.internal:443 --authorize --output-dir reports
```

Or use an allowlist:

```bash
tlswaf cert-audit --target example.internal --allowlist allowlist.txt
```

Dry-run (validate scope/inputs, no network connection):

```bash
tlswaf cert-audit --target example.internal --authorize --dry-run
```

## Output formats

Use `--format` with comma-separated values:

- `json`
- `csv`
- `html`
- `md` (markdown)
- `txt` (plain text)

Example:

```bash
tlswaf config-audit --config-file examples/policy-good.json --format json,csv,html,md,txt
```

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Command completed successfully |
| 1 | Error (validation/config/scope/runtime) |
| 2 | Findings met `--fail-on` threshold |
| 64 | Usage error (no command / bad args) |
| 130 | Interrupted (Ctrl+C) |

Use `--fail-on fail` or `--fail-on warn` in CI to gate on findings.
