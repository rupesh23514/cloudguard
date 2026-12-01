# CloudGuard

**A lightweight, read-only AWS security scanner that finds misconfigurations, maps them to the CIS AWS Foundations Benchmark, and fails your pipeline when it matters.**

[![CI](https://github.com/rupesh23514/cloudguard/actions/workflows/ci.yml/badge.svg)](https://github.com/rupesh23514/cloudguard/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/cloudguard-scanner)](https://pypi.org/project/cloudguard-scanner/)
[![Python](https://img.shields.io/pypi/pyversions/cloudguard-scanner)](https://pypi.org/project/cloudguard-scanner/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Public buckets, SSH open to the internet, console users without MFA: these simple mistakes cause a large share of cloud breaches. Tools like Prowler and ScoutSuite are excellent but large. CloudGuard is the small one: quick to run, easy to read, and adding a check is a single file.

- **Read-only by design.** Only `Describe*`, `List*` and `Get*` calls. It never changes your account.
- **12 checks** across S3, EC2, IAM, CloudTrail and RDS, mapped to CIS controls.
- **Reports for people and pipelines:** a colored terminal table, versioned JSON, and a self-contained HTML report with filters.
- **CI gate:** `--fail-on high` exits with code 1 when it finds something serious.
- **Accepted risks, documented:** exclusions require a written reason.

![CloudGuard scan output](docs/images/scan-output.svg)

## Quick start

```bash
pip install cloudguard-scanner

# Uses your normal AWS credentials (profile, SSO, env vars, assumed role)
cloudguard scan --profile dev --region ap-south-1
```

Or with Docker (credentials mounted read-only):

```bash
docker run --rm -v ~/.aws:/home/app/.aws:ro ghcr.io/rupesh23514/cloudguard scan --profile dev
```

CloudGuard needs read-only permissions: attach the AWS managed **SecurityAudit** policy, or the minimal policy in [docs/iam-policy.md](docs/iam-policy.md).

## Sample output

```text
=================================================================
                 CLOUDGUARD SECURITY REPORT
=================================================================
Account ID:         123456789012
Regions:            us-east-1
Total findings:     6
Passed checks:      1
Failed checks:      5
Failed by severity: CRITICAL 2  HIGH 3
-----------------------------------------------------------------
FINDINGS
-----------------------------------------------------------------
┌──────────┬────────────┬────────┬───────────┬────────────────────┬─────────────────────────────────────────────┐
│ Severity │ Rule       │ Status │ Region    │ Resource           │ Description                                 │
├──────────┼────────────┼────────┼───────────┼────────────────────┼─────────────────────────────────────────────┤
│ CRITICAL │ CG-RDS-001 │ FAIL   │ us-east-1 │ orders-db          │ DB instance orders-db is publicly           │
│          │            │        │           │                    │ accessible.                                 │
│ CRITICAL │ CG-S3-001  │ FAIL   │ global    │ acme-public-assets │ Bucket acme-public-assets has disabled      │
│          │            │        │           │                    │ public access protections: ...              │
│ HIGH     │ CG-CT-001  │ FAIL   │ global    │ cloudtrail         │ No CloudTrail trails exist.                 │
│ HIGH     │ CG-EC2-001 │ FAIL   │ us-east-1 │ sg-6d57326edfadf7… │ Security group exposes SSH (22) to the      │
│          │            │        │           │                    │ public internet.                            │
│ HIGH     │ CG-IAM-001 │ FAIL   │ global    │ alice              │ User alice has a console password but no    │
│          │            │        │           │                    │ MFA.                                        │
└──────────┴────────────┴────────┴───────────┴────────────────────┴─────────────────────────────────────────────┘
-----------------------------------------------------------------
REMEDIATION
-----------------------------------------------------------------
CG-RDS-001 [CIS AWS Foundations Benchmark 2.3.3]: Modify the DB instance and turn off public accessibility. ...
CG-IAM-001 [CIS AWS Foundations Benchmark 1.10]: Enable a virtual or hardware MFA device for the user, ...
...
Scanned us-east-1 with 5 rule(s) in 2.7s: 1 passed, 5 failed, 0 error(s), 0 suppressed.
Security gate FAILED: 5 finding(s) meet the --fail-on high threshold.
```

## Supported checks

CIS references follow the **CIS Amazon Web Services Foundations Benchmark v3.0.0**. Numbering changes between benchmark versions.

| ID | Check | Severity | CIS |
|---|---|---|---|
| `CG-S3-001` | Bucket Block Public Access settings disabled | Critical | 2.1.4 |
| `CG-S3-002` | Bucket has no default encryption | Medium | 2.1.1 |
| `CG-S3-003` | Bucket versioning disabled | Low | n/a |
| `CG-EC2-001` | Security group opens SSH (22) or RDP (3389) to the world | High | 5.2 |
| `CG-EC2-002` | Unencrypted EBS volume | Medium | 2.2.1 |
| `CG-IAM-001` | Console user without MFA | High | 1.10 |
| `CG-IAM-002` | Active access key older than 90 days | Medium | 1.14 |
| `CG-IAM-003` | Root account has access keys or signed in within 90 days | Critical | 1.4, 1.7 |
| `CG-IAM-004` | Password policy shorter than 14 characters or reuse prevention under 24 | Medium | 1.8, 1.9 |
| `CG-CT-001` | No multi-region trail that is logging all management events | High | 3.1 |
| `CG-RDS-001` | RDS instance publicly accessible | Critical | 2.3.3 |
| `CG-COST-001` | Unattached EBS volume or idle Elastic IP | Low | n/a |

See any rule's details with `cloudguard rules show CG-IAM-001`.

## Usage

```text
cloudguard scan [--profile P] [--region R ...|all] [--rules ID ...]
                [--severity LEVEL] [--output console|json|html]
                [--output-file PATH] [--fail-on LEVEL] [--config FILE]
                [--workers N] [--verbose | --quiet]
cloudguard rules list
cloudguard rules show CG-S3-001
cloudguard version
```

| Exit code | Meaning |
|---|---|
| 0 | Scan finished, no failed findings at or above `--fail-on` |
| 1 | Failed findings at or above `--fail-on` (default: high) |
| 2 | Configuration or usage error |
| 3 | Scan incomplete or could not run (credentials, permissions, network) |

`--severity` only filters what the report shows. The `--fail-on` gate always sees every finding, so a filtered report can never hide a blocking issue.

When some API calls fail (for example, one permission is missing), CloudGuard still evaluates everything it could read, prints the full report, and lists the errors. It exits 3 unless there are also blocking findings, which take priority (exit 1).

### Use it in CI

```yaml
# .github/workflows/cloudguard.yml
- uses: aws-actions/configure-aws-credentials@v4
  with:
    role-to-assume: arn:aws:iam::123456789012:role/cloudguard-readonly
    aws-region: us-east-1
- run: pip install cloudguard-scanner
- run: cloudguard scan --region all --fail-on high --output html --output-file cloudguard.html
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: cloudguard-report
    path: cloudguard.html
```

## Configuration

CloudGuard reads `./cloudguard.yaml` if it exists (or `--config PATH`). Precedence, highest first: CLI flags, `CLOUDGUARD_*` environment variables, the config file, defaults.

```yaml
regions: [ap-south-1, us-east-1]   # or [all]
min_severity: medium
fail_on: high
rules:
  disabled: [CG-COST-001]
exclude:
  - rule: CG-S3-001
    resource: my-public-website-bucket
    reason: Static website, public by design
output:
  formats: [console, html]
  directory: ./reports
```

Every exclusion needs a `reason`. That is how security teams track accepted risks. `rule` and `resource` accept globs such as `CG-COST-*`. The file is validated strictly: a typo in a key fails with exit code 2 instead of being silently ignored. See [cloudguard.yaml.example](cloudguard.yaml.example) for every option.

Environment variables: `CLOUDGUARD_PROFILE`, `CLOUDGUARD_REGIONS` (comma-separated), `CLOUDGUARD_MIN_SEVERITY`, `CLOUDGUARD_FAIL_ON`.

## How it works

```text
CLI ──> Orchestrator ──> Collectors (boto3, parallel) ──> Rules Engine ──> Reporters
                              │                                            console / json / html
                              └── AWS account (read-only)
```

Collectors fetch and normalize data, rules judge plain dictionaries (they never call AWS, so they are trivially unit-tested), and reporters present the result. One failing API call or rule becomes an error entry, never a crash. Details: [docs/architecture.md](docs/architecture.md).

## Development

```bash
git clone https://github.com/rupesh23514/cloudguard && cd cloudguard
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pre-commit install

pytest --cov           # unit + moto integration tests, 80% coverage minimum
ruff check . && ruff format --check . && mypy
```

Adding a rule is one file plus tests: see [docs/adding-a-rule.md](docs/adding-a-rule.md). To prove a scan works against real AWS, use the intentionally insecure test environment in [infra/terraform](infra/terraform/README.md).

## Contributing

Contributions are welcome, especially new rules. Read [CONTRIBUTING.md](CONTRIBUTING.md), and look for issues labelled `good first issue`. Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Acknowledgements

Inspired by [Prowler](https://github.com/prowler-cloud/prowler) and [ScoutSuite](https://github.com/nccgroup/ScoutSuite), which remain the right choice when you need hundreds of checks. CloudGuard aims to be the readable, beginner-friendly option.

## License

[MIT](LICENSE)
#   c l o u d g u a r d  
 