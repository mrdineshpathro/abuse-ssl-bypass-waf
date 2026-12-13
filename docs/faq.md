# FAQ

## Is this a WAF bypass tool?

No. The original repository started as a WAF-bypass proof-of-concept. Version
2.0.0 reframes it as a **defensive TLS/WAF configuration auditing toolkit**.
It does not include exploit payloads, bypass automation, or evasion logic.

## Can I scan any website?

No. Non-local targets require explicit authorization (`--authorize`) or an
allowlist. Only assess systems you own or have written permission to test.

## Does it need `curl` or `sslscan`?

Not for the v2 `tlswaf` package. Core v2 features use Python's standard library.
The legacy scripts (preserved for reference) depended on external `curl/sslscan`.

## Why JSON for configs?

JSON is supported by the Python standard library (no extra dependency) and is
easy to validate strictly.

## Are findings definitive?

No. Findings are configuration/observation-based and should be reviewed by a
qualified operator. The report includes limitations and false-positive notes.

## Does it modify targets?

No. It performs read-only TLS handshakes / certificate inspection (when
authorized) and offline config analysis.

## Why is there no LICENSE file?

The original repository did not include a license file, so the licensing status
is unclear. The owner should make an explicit licensing decision before adding
one.
