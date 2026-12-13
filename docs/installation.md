# Installation

## Requirements

- Python 3.11+ (recommended)
- OpenSSL-backed Python `ssl` module (standard on most platforms)
- No third-party runtime dependencies for core features

Optional (for development):
- `pip`, `venv`
- `ruff`, `mypy`, `pytest`, `pytest-cov` (installed via `.[dev]`)

## Install from source (editable)

```bash
git clone https://github.com/mrdineshpathro/abuse-ssl-bypass-waf.git
cd abuse-ssl-bypass-waf
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows (PowerShell)
# .venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Verify

```bash
tlswaf --version
tlswaf doctor
python -m pytest
```

## Platform notes

### Linux / Kali / WSL
- Works with system Python 3.11+.
- For local TLS tests, ensure `openssl` is installed (used by tests to generate fixtures).

### macOS
- Use Python 3.11+ (python.org or Homebrew).
- System LibreSSL/OpenSSL support is handled by Python's `ssl` module.

### Windows
- Use Python 3.11+ from python.org.
- PowerShell activation: `.venv\Scripts\Activate.ps1`.

### Termux (Android)
- Install Python: `pkg install python`
- Some optional system tools may be unavailable; core `tlswaf` commands work with Python stdlib.

## Legacy script

The original PoC script is preserved under `legacy/` and as root legacy files for
historical reference. The supported v2 interface is the `tlswaf` CLI.
