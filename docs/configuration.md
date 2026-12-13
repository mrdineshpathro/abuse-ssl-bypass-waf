# Configuration

## App config (`--config`)

The CLI accepts a JSON app config for defaults. CLI flags override config values.

Example (`examples/app-config.json`):

```json
{
  "target": "localhost:8443",
  "authorize": false,
  "allow_private_ranges": false,
  "timeout_seconds": 5,
  "formats": ["json", "html"],
  "output_dir": "reports",
  "output_prefix": "tlswaf-report",
  "dry_run": false
}
```

Supported keys:

- `target` (string): host[:port] or https://host[:port]
- `port` (int): TCP port
- `authorize` (bool): explicit authorization for non-local targets
- `allowlist` (list[str]): host/IP/CIDR allowlist
- `allow_private_ranges` (bool): allow RFC1918/loopback/link-local targets
- `timeout_seconds` (number): network timeout (0 < n <= 120)
- `formats` (list[str]): report formats
- `output_dir` (string): output directory
- `output_prefix` (string): filename prefix (safe chars only)
- `ca_file` (string): PEM CA bundle path
- `insecure_no_verify` (bool): disable cert verification (diagnostic/local only)
- `dry_run` (bool): validate but do not connect
- `waf_config` (string): policy config path
- `baseline_config` (string): baseline policy config path
- `checks` (list[str]): reserved for future selection
- `verbose` / `debug` / `quiet` / `no_color` (bool)

## Policy config (`config-audit` / `compare`)

The offline WAF/TLS policy config is JSON with top-level sections:
`name`, `target` (optional), `tls`, `headers`, `waf`.

See:
- `examples/policy-good.json`
- `examples/policy-bad.json`

### TLS section
- `min_version`: `TLSv1.0` | `TLSv1.1` | `TLSv1.2` | `TLSv1.3`
- `max_version`: same enum
- `allow_legacy_renegotiation`: bool
- `ciphers`: list of cipher names
- `certificate_max_validity_days`: int
- `prefer_server_ciphers`: bool
- `ocsp_stapling`: bool

### Headers section
- `strict_transport_security`: {enabled, max_age, include_subdomains, preload}
- `x_content_type_options`: string
- `x_frame_options`: string
- `content_security_policy`: string
- `referrer_policy`: string
- `permissions_policy`: string

### WAF section
- `mode`: e.g. `block`, `monitor`
- `inspect_request_body`: bool
- `inspect_response_body`: bool
- `max_request_body_bytes`: int
- `allowed_methods`: list[str]
- `block_on_anomaly`: bool
- `rate_limit`: {enabled, requests_per_minute}
- `managed_rules`: {enabled}

Unknown keys are rejected to prevent silent misconfiguration.
