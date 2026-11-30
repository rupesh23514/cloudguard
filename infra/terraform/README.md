# End-to-end test environment

This Terraform configuration creates a **small, intentionally insecure** set of
AWS resources so you can prove CloudGuard finds real problems on real AWS.

> **Use a dedicated sandbox account.** These resources are insecure by design.
> Always run `terraform destroy` when you are done.

## What it creates

| Resource | Planted issue | Expected finding |
|---|---|---|
| S3 bucket with Block Public Access off | Public access possible | `CG-S3-001` |
| Same bucket, versioning never enabled | No versioning | `CG-S3-003` |
| Security group with port 22 open to `0.0.0.0/0` (attached to nothing) | SSH open to the world | `CG-EC2-001` |
| 1 GiB gp3 EBS volume, `encrypted = false`, unattached | Unencrypted, idle | `CG-EC2-002`\*, `CG-COST-001` |
| IAM user with a console password, no MFA, no permissions | Console user without MFA | `CG-IAM-001` |
| Elastic IP, unassociated (only with `-var create_idle_eip=true`) | Idle Elastic IP | `CG-COST-001` |

\* If EBS encryption by default is turned on in the account, AWS encrypts the
volume anyway and `CG-EC2-002` correctly passes. The verify script accounts
for this.

Account-wide findings such as `CG-IAM-004` (password policy), `CG-CT-001`
(CloudTrail) and `CG-IAM-003` (root) depend on the account's existing
settings, so they are not asserted.

## Cost

- S3 (empty bucket), security group and IAM user: free.
- 1 GiB gp3 volume: inside the free tier (30 GiB of EBS for the first 12
  months), otherwise about USD 0.08 per month.
- Elastic IP (optional): idle public IPv4 addresses are billed hourly
  (about USD 0.005 per hour). Off by default.

## Run it

```bash
cd infra/terraform
terraform init
terraform apply                      # review the plan, then type yes
terraform output -json > ../../tf-outputs.json
cd ../..

cloudguard scan --region us-east-1 --output json --output-file report.json --fail-on critical
python scripts/verify_e2e.py tf-outputs.json report.json
```

The output should end with `All planted issues were detected.`

## Clean up (do not skip)

```bash
cd infra/terraform
terraform destroy
```

The Terraform state holds the IAM user's generated password. Delete
`terraform.tfstate*` after destroying, and never commit it (it is already in
`.gitignore`).
