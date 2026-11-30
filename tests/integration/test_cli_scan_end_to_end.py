"""
Run the real CLI against moto, with no part of the pipeline mocked.

This exercises rule loading, collector selection, rule instantiation,
config exclusions, the JSON reporter and exit codes together.
"""

import json

import boto3
import pytest
from moto import mock_aws
from typer.testing import CliRunner

from cloudguard import cli

REGION = "us-east-1"

runner = CliRunner()


@pytest.fixture
def aws(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", REGION)
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    for name in ("CLOUDGUARD_REGIONS", "CLOUDGUARD_MIN_SEVERITY", "CLOUDGUARD_FAIL_ON"):
        monkeypatch.delenv(name, raising=False)
    # Keep a developer's own ./cloudguard.yaml out of the test.
    monkeypatch.chdir(tmp_path)

    with mock_aws():
        yield boto3.Session(region_name=REGION)


def scan(*args):
    return runner.invoke(
        cli.app,
        ["scan", "--region", REGION, "--output", "json", *args],
    )


def report_from(output: str) -> dict:
    start = output.index("{")
    end = output.rindex("}") + 1
    return json.loads(output[start:end])


def test_real_scan_finds_planted_issues(aws):
    aws.client("s3").create_bucket(Bucket="planted-public-bucket")
    aws.client("rds").create_db_instance(
        DBInstanceIdentifier="planted-public-db",
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="admin_user",
        MasterUserPassword="not-a-real-pw-123",
        AllocatedStorage=20,
        PubliclyAccessible=True,
    )

    result = scan("--rules", "CG-S3-001", "--rules", "CG-RDS-001")

    assert result.exit_code == 1, result.output
    report = report_from(result.output)
    failed = {
        (f["rule_id"], f["resource_id"])
        for f in report["findings"]
        if f["status"] == "fail"
    }
    assert ("CG-S3-001", "planted-public-bucket") in failed
    assert ("CG-RDS-001", "planted-public-db") in failed
    assert report["errors"] == []


def test_exclusion_with_reason_clears_gate(aws, tmp_path):
    aws.client("s3").create_bucket(Bucket="my-public-website-bucket")
    config = tmp_path / "cloudguard.yaml"
    config.write_text(
        "exclude:\n"
        "  - rule: CG-S3-001\n"
        "    resource: my-public-website-bucket\n"
        "    reason: Static website, public by design\n",
        encoding="utf-8",
    )

    result = scan("--rules", "CG-S3-001", "--config", str(config))

    assert result.exit_code == 0, result.output
    assert "1 finding(s) suppressed" in result.output
    assert report_from(result.output)["findings"] == []


def test_invalid_config_exits_2(aws, tmp_path):
    config = tmp_path / "bad.yaml"
    config.write_text(
        "exclude:\n  - rule: CG-S3-001\n    resource: x\n", encoding="utf-8"
    )

    result = scan("--config", str(config))

    assert result.exit_code == 2
    assert "reason" in result.output


def test_unknown_disabled_rule_exits_2(aws, tmp_path):
    config = tmp_path / "cloudguard.yaml"
    config.write_text("rules:\n  disabled: [CG-NOPE-999]\n", encoding="utf-8")

    result = scan("--config", str(config))

    assert result.exit_code == 2
    assert "CG-NOPE-999" in result.output


def test_rules_list_shows_full_catalog():
    result = runner.invoke(cli.app, ["rules", "list"])

    assert result.exit_code == 0
    for rule_id in (
        "CG-S3-001",
        "CG-S3-002",
        "CG-S3-003",
        "CG-EC2-001",
        "CG-EC2-002",
        "CG-IAM-001",
        "CG-IAM-002",
        "CG-IAM-003",
        "CG-IAM-004",
        "CG-CT-001",
        "CG-RDS-001",
        "CG-COST-001",
    ):
        assert rule_id in result.output
