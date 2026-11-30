# Security policy

CloudGuard is a security tool, so its own security matters. Thank you for
helping keep it trustworthy.

## Supported versions

| Version | Supported |
|---|---|
| 1.x | Yes |
| < 1.0 | No |

## Reporting a vulnerability

**Please do not open a public issue for security problems.**

Report privately through GitHub:
**[Report a vulnerability](https://github.com/rupesh23514/cloudguard/security/advisories/new)**
(the repository's *Security* tab, then *Report a vulnerability*).

Please include:

- the CloudGuard version (`cloudguard version`) and how you installed it
- what an attacker could do, and the conditions needed
- steps to reproduce, or a proof of concept
- any suggested fix

Never include real credentials or data from an account you do not own.

## What to expect

| Step | Target time |
|---|---|
| Acknowledgement of your report | within 3 business days |
| Initial assessment (accepted or not, severity) | within 7 days |
| Fix released for confirmed high or critical issues | within 30 days |

You will be kept informed, and credited in the release notes and advisory
unless you prefer to stay anonymous.

## Scope

In scope:

- CloudGuard writing to, or changing, an AWS account
- credentials, secrets or object contents appearing in reports or logs
- injection in the HTML report (all AWS values must be escaped)
- vulnerabilities in the published package or Docker image
- unsafe handling of the config file

Out of scope:

- misconfigurations in your AWS account that CloudGuard did not detect
  (please open a **New rule request** issue instead)
- vulnerabilities in dependencies with no exploitable path in CloudGuard
  (Dependabot and pip-audit track these)

## Security design

- Read-only API calls only; see [docs/iam-policy.md](docs/iam-policy.md).
- CloudGuard never reads, stores or prints credentials; it uses the standard
  AWS credential chain.
- Reports contain resource identifiers and settings, never object contents
  or secret values.
- Releases are built and published only from CI, using PyPI trusted
  publishing (no stored API tokens).
- CI runs Bandit, pip-audit and CodeQL; Dependabot keeps dependencies current.
