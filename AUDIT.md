# Audit Report — abuse-ssl-bypass-waf

**Audit date:** 2026-12-13  
**Audited revision:** `c28f98e` (`main`, "compatible with python3")  
**Auditor:** automated modernization pass (v2.0.0 planning)  
**Scope:** source code, configuration, dependencies, documentation, security posture, portability, and licensing.

## 1. Executive summary

The repository is a small, single-purpose Python script (323 LOC across `abuse-ssl-bypass-waf.py` and `config.py`) that probes which SSL/TLS ciphers a target server accepts (via `sslscan`) and then re-issues a WAF-triggering HTTP request (via `curl`) using each cipher to observe whether the response differs. It was written for Python 2/3 compatibility and Windows-centric bundled binaries.

The codebase is functional as a proof-of-concept but is not maintainable, testable, or safe to operate by modern standards. The v2.0.0 modernization pivots the project to a **defensive TLS/WAF configuration auditing toolkit**: certificate inspection, TLS configuration compliance checks, offline WAF/config validation, and professional reporting. The original bypass-oriented script is preserved under `legacy/` for historical reference only and is not the promoted interface.

## 2. Repository inventory

| Path | Type | Notes |
|---|---|---|
| `abuse-ssl-bypass-waf.py` | Python script (171 lines) | Main CLI/logic; global state; subprocess orchestration. |
| `config.py` | Python config (90 lines) | Platform detection, tool paths, command lists, payloads. |
| `README.md` | Documentation (62 lines) | Basic usage; references original blog post. |
| `pictures/` | Images | README screenshots / diagram. |
| `curl/` | Bundled binaries | Windows curl builds (AMD64/I386) + patch file. |
| `sslscan/` | Directory | Empty in working tree (binary expected on Windows). |
| `.gitignore` | Config | Ignores `.idea`. |
| `LICENSE` | **Missing** | No license file present. |
| Tests | **Missing** | No test suite. |
| Packaging | **Missing** | No `pyproject.toml`/`setup.py`/`requirements.txt`. |
| CI | **Missing** | No GitHub Actions workflows. |

## 3. Code quality findings

### 3.1 Architecture / maintainability
- **Monolithic script with global mutable state.** `target`, `count`, `base_length`, `cipher_content_length`, `mutex`, `enable_waf_keyword`, `hit_waf_regex` are module globals mutated at runtime. This makes the code non-reentrant and untestable.
- **No separation of concerns.** CLI parsing, subprocess execution, cipher parsing, request orchestration, and reporting are interleaved.
- **No package structure / entry point.** Script is run directly; no importable API.
- **Magic values / hard-coded payloads.** WAF probe payload (`/?Lid=1%27or%271%27=%271..%2F..%2F..%2Fetc%2Fpasswd`) is embedded in config.
- **Dead/commented-out code.** Commented command-string variants left in `config.py`.

### 3.2 Correctness / bugs
- **Command-list mutation side effect.** `curl_request()` appends/removes the target from the passed-in command list in place. Because `curl_command` / `alive_command` / `ciphers_command` are shared mutable lists from `config.py`, repeated calls corrupt state across threads/iterations.
- **`get_supported_ciphers()` crashes on failure.** When `curl_request()` returns `None` (timeout/error), `body.decode()` raises `AttributeError`.
- **Bytes/str regex mismatch (Python 3).** `re.findall(hit_waf_regex, cipher_response)` passes a `str` pattern and `bytes` subject (subprocess stdout). This raises `TypeError` on Python 3.
- **`single_cipher_request()` assumes non-None response.** `len(cipher_response)` fails when the request timed out.
- **Thread-unsafe counter.** `count` is incremented inside the lock but is also reset to `0` at the start of each `single_cipher_request()` invocation, defeating its purpose; the final success condition is unreliable.
- **IndexError on empty results.** `list(dict(cipher_content_length[0]).values())[0]` fails when no cipher produced a differing length (empty list).
- **`is_alive()` treats any response as alive.** An error page / WAF block page is counted as "alive", which is misleading but not a crash.
- **`exit()` used for control flow.** Calls `sys.exit` via the site built-in; inconsistent with library-style error handling.
- **User-Agent quoting bug.** `curl_command` includes `-A` value with embedded literal quotes (`'"Mozilla...'`), sending a malformed User-Agent.

### 3.3 Security / safety issues
- **WAF-bypass payloads baked in.** The default probe is an SQLi/path-traversal payload. This is offensive by design and conflicts with defensive-audit goals.
- **No authorization/scope controls.** Any HTTPS target can be probed; no explicit ownership/authorization confirmation, no allowlist, no dry-run.
- **No input validation.** `target` is passed through to subprocess commands after minimal normalization; malformed input is not rejected early.
- **Subprocess execution with external binaries.** Depends on system `curl`/`sslscan` and bundled Windows binaries of unknown provenance. No integrity verification, no version check, no safe-path resolution.
- **No sensitive-data redaction.** Output is printed directly; no structured logging or redaction.
- **No TLS verification controls surfaced.** Relies on `curl` defaults; no explicit certificate validation policy.
- **Bundled binaries in repo.** `curl/AMD64/*`, `curl/I386/*` are committed binaries (attack surface / supply-chain concern). Provenance and licensing for these binaries are undocumented.

### 3.4 Portability
- **Windows-first paths.** `config.py` assumes `sslscan.exe` / `curl.exe` under repo root on Windows; Linux paths are hard-coded (`/usr/local/bin/sslscan`, `/usr/bin/curl`).
- **No macOS/Termux consideration.**
- **Python 2 compatibility code is obsolete.** `ver_egt_3()`, `unicode`/bytes decode guards, `urlparse` fallback.
- **`sslscan` output parsing is brittle.** Depends on a specific human-readable output format.

### 3.5 Dependencies / supply chain
- **Runtime:** no Python package dependencies declared; relies on external `curl` and `sslscan` binaries.
- **No dependency pinning, no lockfile, no SBOM.**
- **No vulnerability auditing.**

## 4. Documentation findings
- README is minimal and usage-focused; no installation matrix, no security/legal notice, no contribution guide, no changelog, no architecture docs.
- No explanation of defensive vs. offensive use boundaries.
- Claims/wording promotes WAF bypass ("Abusing SSL/TLS Ciphers Cannot Bypass Waf", "Find Bypass Cipher").
- No badges (or badges would be unverified).

## 5. Testing / CI findings
- No automated tests.
- No linter/formatter/type-check configuration.
- No CI workflows.
- No coverage reporting.

## 6. Licensing and attribution

- **No `LICENSE` file is present.** The licensing status is therefore unclear.
- Source headers state `# Build By LandGrey`.
- README references LandGrey's blog post.
- The v2.0.0 modernization **preserves existing attribution** (`AUTHORS.md`, legacy headers retained). **No new license is added** because the original license could not be verified; adding one would be an owner decision. This is flagged as a blocker for distribution.

## 7. Risk summary

| Risk | Severity | Notes |
|---|---|---|
| Offensive payload/bypass behavior | High | Conflicts with defensive-use requirement; must not be promoted/extended. |
| No authorization/scope guardrails | High | Tool can target arbitrary hosts. |
| Unverified bundled binaries | High | Supply-chain/provenance unknown. |
| No input validation / command mutation | Medium | Fragile execution; potential misuse. |
| No tests/CI | Medium | Regressions undetectable. |
| No license | Medium | Reuse/distribution rights unclear. |
| Python 2 dead code / portability gaps | Low | Maintenance burden. |

## 8. Modernization decisions (v2.0.0)

1. Reframe project as a **defensive TLS/WAF configuration auditing toolkit**.
2. Preserve original script under `legacy/` with attribution; do not extend bypass behavior.
3. Build a new `tlswaf` Python package (Python >= 3.11) with CLI, tests, reports, and CI.
4. Use standard-library TLS/certificate inspection (`ssl`, `socket`, `hashlib`) where possible; no bundled binaries required for core features.
5. Require explicit authorization/scope confirmation for any non-local network target.
6. Provide offline config analysis and local mock-server test fixtures (no live bypass/evasion).
7. Add CI, linting, type checking, dependency audit, and CodeQL.
8. Do not add a LICENSE file without owner decision; document the blocker.

## 9. Acceptance criteria (high level)

- `python -m pytest` passes locally for the new test suite.
- `ruff check` passes for the new package/tests.
- `python -m tlswaf --help` works and documents defensive scope.
- Certificate inspection works against a local self-signed test server.
- Offline WAF/TLS config analysis detects known-bad settings from fixtures.
- JSON/CSV/HTML/Markdown/text reports are generated and schema-stable.
- No offensive bypass payloads are added; legacy payloads are not promoted.
- Sensitive values are redacted in logs/reports where applicable.
- Original attribution preserved; license status documented honestly.
