# Troubleshooting

## `Target ... is not authorized`

Non-local targets require explicit authorization.

Use one of:
- `--authorize` (after confirming you have permission)
- `--allowlist allowlist.txt`
- `--allow-private-ranges` (for private RFC1918 targets, if appropriate)
- local/loopback targets (`localhost`, `127.0.0.1`, `::1`) for testing

## Certificate verification failed

This is reported as a finding (CERT-002). Common causes:
- self-signed certificate
- incomplete chain
- hostname mismatch
- unknown CA
- expired certificate

For local diagnostics only, you can use `--insecure-no-verify` (the report will
mark the result as unverified).

## `Connection ... timed out` / connection errors

- verify the host/port is reachable
- check firewall rules
- increase `--timeout`
- use `--dry-run` to validate inputs/scope without connecting

## TLS protocol probe limitations

Protocol probing depends on the local Python/OpenSSL build. Older protocol
versions may be unavailable locally, which is reported as a limitation.

## `config... is not valid JSON`

`tlswaf` config/policy files use JSON. Check:
- file encoding (UTF-8)
- trailing commas (not allowed in JSON)
- correct key names (unknown keys are rejected)

## No color output / weird terminal characters

Use `--no-color` or set `NO_COLOR=1`. Colors are also disabled automatically
when stderr is not a TTY.

## Windows notes

- Use PowerShell venv activation: `.venv\Scripts\Activate.ps1`
- If `openssl` is missing, certificate generation for local tests may fail; core
  CLI still works.

## Termux notes

- Install Python: `pkg install python`
- Optional binaries like `openssl` may need `pkg install openssl`.
