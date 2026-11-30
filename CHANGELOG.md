# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0] - Unreleased

First public release.

### Added

- **12 security checks** mapped to the CIS AWS Foundations Benchmark v3.0.0:
  - S3: public access protection (`CG-S3-001`), default encryption
    (`CG-S3-002`), versioning (`CG-S3-003`)
  - EC2: SSH/RDP open to the world (`CG-EC2-001`), unencrypted EBS volumes
    (`CG-EC2-002`)
  - IAM: console users without MFA (`CG-IAM-001`), access keys older than
    90 days (`CG-IAM-002`), root access keys or recent root use
    (`CG-IAM-003`), weak password policy (`CG-IAM-004`)
  - CloudTrail: multi-region trail logging all management events
    (`CG-CT-001`)
  - RDS: publicly accessible instances (`CG-RDS-001`)
  - Cost: unattached EBS volumes and idle Elastic IPs (`CG-COST-001`)
- Collectors for S3, EC2, IAM (credential report), CloudTrail and RDS, run
  in parallel across regions with adaptive retries.
- `--region all` scans every region enabled in the account.
- Reports: Rich console table, versioned JSON (`schema_version` 1.0), and a
  self-contained HTML report with a severity chart and filters.
- CI gate: `--fail-on` with exit codes 0 (clean), 1 (blocking findings),
  2 (usage or config error), 3 (incomplete scan).
- `cloudguard.yaml` and `CLOUDGUARD_*` environment configuration, validated
  strictly; exclusions require a documented reason and support globs.
- `--verbose` (progress and per-rule timing) and `--quiet` logging.
- Fail-soft scanning: permission errors are reported without hiding the
  rest of the results.
- Docker image (multi-stage, non-root) and PyPI package
  `cloudguard-scanner`.
- Terraform test environment with intentionally insecure resources and a
  verification script.
- CI: tests on Python 3.11 to 3.13, ruff, mypy, coverage, Bandit,
  pip-audit, CodeQL, Docker build; release workflow for PyPI, GHCR and
  GitHub Releases.

[Unreleased]: https://github.com/rupesh23514/cloudguard/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/rupesh23514/cloudguard/releases/tag/v1.0.0
