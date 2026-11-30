"""
Check a CloudGuard JSON report against the Terraform test environment.

Usage:
    terraform -chdir=infra/terraform output -json > tf-outputs.json
    cloudguard scan --region us-east-1 --output json --output-file report.json
    python scripts/verify_e2e.py tf-outputs.json report.json
"""

import json
import sys
from pathlib import Path


def expected_findings(outputs: dict) -> set[tuple[str, str]]:
    value = {name: item["value"] for name, item in outputs.items()}

    expected = {
        ("CG-S3-001", value["public_bucket"]),
        ("CG-S3-003", value["public_bucket"]),
        ("CG-EC2-001", value["open_ssh_security_group"]),
        ("CG-COST-001", value["unencrypted_volume"]),
        ("CG-IAM-001", value["no_mfa_user"]),
    }

    if value.get("unencrypted_volume_encrypted") is False:
        expected.add(("CG-EC2-002", value["unencrypted_volume"]))

    if value.get("idle_eip_allocation_id"):
        expected.add(("CG-COST-001", value["idle_eip_allocation_id"]))

    return expected


def main(outputs_path: str, report_path: str) -> int:
    outputs = json.loads(Path(outputs_path).read_text(encoding="utf-8"))
    report = json.loads(Path(report_path).read_text(encoding="utf-8"))

    failed = {
        (finding["rule_id"], finding["resource_id"])
        for finding in report["findings"]
        if finding["status"] == "fail"
    }

    expected = expected_findings(outputs)
    missing = expected - failed

    for rule_id, resource_id in sorted(expected):
        mark = "MISSING" if (rule_id, resource_id) in missing else "found  "
        print(f"{mark} {rule_id:<12} {resource_id}")

    if missing:
        print(f"\n{len(missing)} planted issue(s) were not detected.")
        return 1

    print("\nAll planted issues were detected.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
