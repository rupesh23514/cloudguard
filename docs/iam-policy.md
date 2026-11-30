# IAM permissions

CloudGuard is read-only. It needs permission to *describe* your account, never
to change it.

## Easiest option: SecurityAudit

Attach the AWS managed policy **`arn:aws:iam::aws:policy/SecurityAudit`** to the
user or role that runs CloudGuard. It covers every call CloudGuard makes, plus
the calls future rules will need.

## Minimal policy

If you prefer least privilege, this policy grants exactly what CloudGuard v1.0
uses:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudGuardReadOnly",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketVersioning",

        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVolumes",
        "ec2:DescribeAddresses",

        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:GetAccountPasswordPolicy",

        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",

        "rds:DescribeDBInstances"
      ],
      "Resource": "*"
    }
  ]
}
```

`sts:GetCallerIdentity` (used to print the account ID) needs no permission.

## Why each permission is needed

| Permission | API call | Used by |
|---|---|---|
| `s3:ListAllMyBuckets` | `ListBuckets` | all S3 rules |
| `s3:GetEncryptionConfiguration` | `GetBucketEncryption` | `CG-S3-002` |
| `s3:GetBucketPublicAccessBlock` | `GetPublicAccessBlock` | `CG-S3-001` |
| `s3:GetBucketVersioning` | `GetBucketVersioning` | `CG-S3-003` |
| `ec2:DescribeRegions` | `DescribeRegions` | `--region all` |
| `ec2:DescribeSecurityGroups` | `DescribeSecurityGroups` | `CG-EC2-001` |
| `ec2:DescribeVolumes` | `DescribeVolumes` | `CG-EC2-002`, `CG-COST-001` |
| `ec2:DescribeAddresses` | `DescribeAddresses` | `CG-COST-001` |
| `iam:GenerateCredentialReport` | `GenerateCredentialReport` | `CG-IAM-001` to `003` |
| `iam:GetCredentialReport` | `GetCredentialReport` | `CG-IAM-001` to `003` |
| `iam:GetAccountPasswordPolicy` | `GetAccountPasswordPolicy` | `CG-IAM-004` |
| `cloudtrail:DescribeTrails` | `DescribeTrails` | `CG-CT-001` |
| `cloudtrail:GetTrailStatus` | `GetTrailStatus` | `CG-CT-001` |
| `cloudtrail:GetEventSelectors` | `GetEventSelectors` | `CG-CT-001` |
| `rds:DescribeDBInstances` | `DescribeDBInstances` | `CG-RDS-001` |

### A note on `GenerateCredentialReport`

This is the one call that is not a pure read: it asks IAM to build (or refresh)
the account's credential report, a CSV summary of users, MFA and access keys.
It changes no configuration and has no security impact, and AWS includes it
in the SecurityAudit policy. CloudGuard uses it because the report gives all
user, MFA, access-key and root data in one call instead of several per user.

## Missing permissions

If a permission is missing, CloudGuard does not crash. The affected checks
are reported as errors, everything else is still evaluated, the full report
is printed, and the scan exits with code 3 (unless blocking findings were
found, which exit with code 1).

## Running from CI

Prefer a role assumed through OIDC (for example `aws-actions/configure-aws-credentials`
in GitHub Actions) over long-lived access keys. Attach the policy above, or
SecurityAudit, to that role.
