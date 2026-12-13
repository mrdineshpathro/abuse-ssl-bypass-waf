# Migration guide (legacy -> v2.0.0)

## What changed

v2.0.0 modernizes the repository into a **defensive TLS/WAF configuration
auditing toolkit** (`tlswaf`).

The original PoC (`abuse-ssl-bypass-waf.py`) was designed to probe WAF behavior
by sending requests with different TLS ciphers and a WAF-triggering payload.
That bypass-oriented workflow is **not** the promoted v2 interface.

## Legacy script

- Preserved at: `legacy/abuse-ssl-bypass-waf.py` and `legacy/config.py`
- Original root copies remain for historical reference.
- No new bypass/evasion features will be added.

## New v2 equivalent workflows

| Legacy intent | v2 defensive workflow |
|---|---|
| Check target TLS behavior | `tlswaf cert-audit --target <host> --authorize` (authorized targets only) |
| Inspect supported/negotiated TLS | Certificate/TLS compliance findings + negotiated protocol/cipher |
| Understand configuration risk | `tlswaf config-audit --config-file policy.json` |
| Compare policies | `tlswaf compare --config-file current.json --baseline baseline.json` |
| Produce evidence/report | `--format json,csv,html,md,txt` |

## Key differences

- **Defensive only:** no exploit payloads or WAF bypass automation.
- **Scope controls:** non-local targets require `--authorize` or allowlist.
- **No curl/sslscan dependency:** core uses Python stdlib.
- **Structured reports:** machine-readable + human-readable outputs.
- **Tests/CI:** automated quality checks.

## Recommended migration

1. Install v2 (`pip install -e .`).
2. Run `tlswaf doctor`.
3. Create a policy JSON (see `examples/policy-good.json`).
4. Run `tlswaf config-audit --config-file policy.json --format json,html`.
5. For authorized live endpoints, run `tlswaf cert-audit --target ... --authorize`.
