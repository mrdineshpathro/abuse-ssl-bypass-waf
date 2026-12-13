# Security Policy

## Project scope (defensive)

`tlswaf` is a **defensive** TLS/WAF configuration auditing toolkit. It is intended for:

- authorized security assessments
- configuration validation
- certificate/TLS hygiene checks
- offline policy review
- local testing with fixtures

It must **not** be used for unauthorized scanning, exploitation, or WAF bypass/evasion.

## Supported versions

| Version | Supported |
|---|---|
| 2.x | Yes (current) |
| < 2.0.0 (legacy script) | No |

## Reporting a vulnerability

Please do **not** report suspected vulnerabilities in public issues.

Preferred path:
1. Use GitHub's private vulnerability reporting for this repository (if enabled by the owner).
2. If private reporting is not available, open a minimal issue asking for a private contact channel **without** disclosing exploit details.

Include (privately):
- affected version/commit
- impact and attack scenario
- reproduction steps or proof of concept (minimal)
- suggested mitigation, if known

## Response expectations

This is a community-maintained repository. Maintainers will make a best effort to
acknowledge and triage reports, but response times are not guaranteed.

## Disclosure guidance

- Do not publish exploit details before a fix/mitigation is available.
- Do not include secrets, personal data, or third-party private data in reports.
- For TLS/cert issues, prefer synthetic/local reproduction where possible.

## Security design notes

- Non-local network targets require explicit authorization (`--authorize` or allowlist).
- The core tool uses ordinary TLS certificate validation by default.
- No bypass/evasion/exploit payloads are included.
- Report/logging paths apply basic sensitive-value redaction.
