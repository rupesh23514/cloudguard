# Contributing to CloudGuard

Thanks for helping! New rules are the most valuable contribution, and the
codebase is built so that a rule is a single file plus tests.

## Ground rules

- **Read-only, always.** CloudGuard must never modify an AWS account. PRs that
  call anything other than `Describe*`, `List*` or `Get*` APIs will not be
  merged (the one existing exception, `GenerateCredentialReport`, is
  documented in [docs/iam-policy.md](docs/iam-policy.md)).
- **No credentials in code, tests, issues or logs.** Tests use moto and fake
  values only.
- Be kind. This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Setup

```bash
git clone https://github.com/rupesh23514/cloudguard && cd cloudguard
python -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pre-commit install
```

Python 3.11 or newer is required.

## Running checks

```bash
pytest                      # all tests (no AWS account needed, moto mocks AWS)
pytest --cov                # with coverage; CI requires 80% or more
ruff check .                # lint
ruff format .               # format
mypy                        # types
bandit -c pyproject.toml -r src
```

Pre-commit runs ruff, formatting and mypy on every commit.

## Adding a rule

Follow [docs/adding-a-rule.md](docs/adding-a-rule.md). Requirements:

1. ID in the form `CG-<SERVICE>-<NNN>`, never reused.
2. At least one **failing** and one **passing** test (plus `ERROR` if the
   rule handles unknown data).
3. A compliance reference (CIS control) where one exists, or `[]`.
4. A row in the README rule table and a CHANGELOG entry.
5. Any new IAM permission added to `docs/iam-policy.md`.

Not sure a rule fits? Open a **New rule request** issue first.

## Pull request process

1. Fork, then create a branch: `git checkout -b rule/rds-encryption`.
2. Keep PRs focused: one rule or one fix per PR.
3. Write clear commit messages in the imperative mood ("Add CG-RDS-002 ...").
4. Make sure CI is green: tests on Python 3.11 to 3.13, lint, types,
   security checks and the Docker build.
5. Fill in the PR template checklist.

A maintainer will review within a few days. Small follow-up requests are
normal and not a rejection.

## Reporting bugs and security issues

- Bugs: open an issue with the **Bug report** template. Redact account IDs
  and resource names you consider sensitive.
- Vulnerabilities in CloudGuard itself: **do not open a public issue.** See
  [SECURITY.md](SECURITY.md).

## Releasing (maintainers)

1. Update `__version__` in `src/cloudguard/__init__.py`.
2. Move **Unreleased** entries in CHANGELOG.md under a new
   `## [X.Y.Z] - YYYY-MM-DD` heading.
3. Commit, then tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`.
4. The release workflow checks the tag matches the version, runs the tests,
   publishes to PyPI (trusted publishing) and GHCR, and creates the GitHub
   Release from the CHANGELOG.
