# Contributing

Thanks for considering a contribution. This project is a **defensive** TLS/WAF
configuration auditing toolkit. Contributions must not add bypass/evasion
payloads, exploit automation, or unauthorized scanning features.

## Ground rules

- Be respectful (see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- Keep changes focused and reviewable.
- Preserve original attribution.
- Do not add secrets, credentials, or personal data.
- Do not weaken security controls or tests to make CI pass.
- Only test systems you own or are explicitly authorized to assess.

## Development setup

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Running checks

```bash
python -m ruff check src tests
python -m ruff format --check src tests
python -m mypy src
python -m pytest
python -m pytest --cov=tlswaf --cov-report=term-missing
```

## Branching and commits

- Do not push directly to `main`.
- Use a descriptive branch name (e.g., `feat/config-audit`, `fix/cert-parser`).
- Use Conventional Commits:
  - `feat:` new feature
  - `fix:` bug fix
  - `docs:` documentation
  - `test:` tests
  - `ci:` CI/workflow changes
  - `refactor:` refactoring
  - `security:` security improvement

## Pull requests

Include:
- what changed and why
- linked issue (if applicable)
- test results (commands run and outcomes)
- docs updates for user-visible behavior
- security considerations (scope/validation/secret handling)

Do not merge without maintainer/owner approval.

## Reporting security issues

Please follow [SECURITY.md](SECURITY.md). Do not open public issues for
unverified vulnerabilities.

## Good first issues

Good starter contributions:
- documentation clarifications
- additional offline config validation rules (defensive)
- test coverage for edge cases
- report formatting improvements
- cross-platform CLI polish
