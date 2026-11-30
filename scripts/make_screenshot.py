"""
Regenerate docs/images/scan-output.svg from a real scan against moto.

    python scripts/make_screenshot.py
"""

import os
from pathlib import Path

os.environ.update(
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_DEFAULT_REGION="us-east-1",
)

import boto3
from moto import mock_aws
from rich.console import Console
from rich.text import Text

from cloudguard.collectors import collectors_for
from cloudguard.engine.orchestrator import ScanOrchestrator
from cloudguard.reporters.console_reporter import render_console
from cloudguard.rules import load_builtin_rules
from cloudguard.rules.registry import get_rule
from cloudguard.session import ScanSession

RULES = ["CG-S3-001", "CG-EC2-001", "CG-IAM-001", "CG-RDS-001", "CG-CT-001"]


def plant(session: boto3.Session) -> None:
    session.client("s3").create_bucket(Bucket="acme-public-assets")
    ec2 = session.client("ec2")
    group = ec2.create_security_group(GroupName="legacy-ssh", Description="demo")
    ec2.authorize_security_group_ingress(
        GroupId=group["GroupId"],
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    iam = session.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Demo-only-pw-123!")
    session.client("rds").create_db_instance(
        DBInstanceIdentifier="orders-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="dbadmin",
        MasterUserPassword="demo-only-pw-123",
        AllocatedStorage=20,
        PubliclyAccessible=True,
    )


def main() -> None:
    load_builtin_rules()
    rules = [get_rule(rule_id) for rule_id in RULES]

    with mock_aws():
        raw = boto3.Session(region_name="us-east-1")
        plant(raw)
        result = ScanOrchestrator(
            ScanSession(raw),
            collectors_for({rule.service for rule in rules}),
            [rule() for rule in rules],
        ).run_scan(["us-east-1"])

    result.findings = [f for f in result.findings if f.status.value != "pass"]
    ansi = render_console(result, color=True)

    console = Console(record=True, width=120, force_terminal=True)
    console.print("$ cloudguard scan --region us-east-1", style="bold green")
    console.print(Text.from_ansi(ansi))
    console.print(
        "Security gate FAILED: 5 finding(s) meet the --fail-on high threshold.",
        style="red",
    )

    out = Path("docs/images/scan-output.svg")
    out.write_text(console.export_svg(title="cloudguard scan"), encoding="utf-8")
    print(f"Wrote {out}")


if __name__ == "__main__":
    main()
