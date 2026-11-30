## What does this change?

<!-- One or two sentences. Link the issue: Closes #... -->

## Type of change

- [ ] New rule
- [ ] Bug fix
- [ ] Feature / improvement
- [ ] Docs / CI / tooling

## Checklist

- [ ] `ruff check .`, `ruff format --check .` and `mypy` pass
- [ ] `pytest` passes and coverage stays at or above 80%
- [ ] **New rules:** at least one passing and one failing test, a CIS reference (or `[]` with a reason), and a row in the README rule table
- [ ] Only read-only AWS APIs (`Describe*`, `List*`, `Get*`) are used, and docs/iam-policy.md is updated if new permissions are needed
- [ ] CHANGELOG.md updated under **Unreleased**
