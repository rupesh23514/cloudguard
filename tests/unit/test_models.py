
from datetime import UTC, datetime

from cloudguard.models import (
    Finding,
    ScanResult,
    Severity,
    Status,
)


def test_finding_creation():
    finding = Finding(
        rule_id="CG-S3-002",
        title="S3 encryption disabled",
        severity=Severity.MEDIUM,
        status=Status.FAIL,
        service="s3",
        region="ap-south-1",
        resource_id="my-test-bucket",
        description="Bucket does not have encryption enabled",
        remediation="Enable default bucket encryption",
        compliance=["CIS 2.1.1"],
    )

    assert finding.rule_id == "CG-S3-002"
    assert finding.severity == Severity.MEDIUM
    assert finding.status == Status.FAIL


def test_scan_result_counts():
    now = datetime.now(UTC)

    finding1 = Finding(
        rule_id="CG-S3-001",
        title="Public bucket",
        severity=Severity.CRITICAL,
        status=Status.FAIL,
        service="s3",
        region="global",
        resource_id="bucket-1",
        description="Bucket is public",
        remediation="Block public access",
    )

    finding2 = Finding(
        rule_id="CG-S3-002",
        title="Encryption enabled",
        severity=Severity.MEDIUM,
        status=Status.PASS,
        service="s3",
        region="global",
        resource_id="bucket-2",
        description="Encryption is enabled",
        remediation="No action required",
    )

    result = ScanResult(
        account_id="123456789012",
        started_at=now,
        findings=[finding1, finding2],
    )

    assert result.total_findings == 2
    assert result.failed_findings == 1
    assert result.passed_findings == 1
