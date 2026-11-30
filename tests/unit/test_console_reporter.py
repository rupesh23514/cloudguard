
from datetime import UTC, datetime

from cloudguard.models import Finding, ScanResult, Severity, Status
from cloudguard.reporters.console_reporter import render_console


def test_render_console_with_findings():
    result = ScanResult(
        account_id="123456789012",
        started_at=datetime.now(UTC),
        findings=[
            Finding(
                rule_id="CG-S3-002",
                title="S3 bucket encryption disabled",
                severity=Severity.MEDIUM,
                status=Status.FAIL,
                service="s3",
                region="global",
                resource_id="example-bucket",
                description="Default encryption is not enabled.",
                remediation="Enable default server-side encryption.",
                compliance=["CIS AWS Foundations Benchmark 2.1.1"],
            )
        ],
    )

    report = render_console(result)

    assert "CLOUDGUARD SECURITY REPORT" in report
    assert "123456789012" in report
    assert "CG-S3-002" in report
    assert "MEDIUM" in report
    assert "FAIL" in report
    assert "example-bucket" in report


def test_render_console_without_findings():
    result = ScanResult(
        account_id="123456789012",
        started_at=datetime.now(UTC),
    )

    report = render_console(result)

    assert "No findings detected." in report
    assert "Total findings:     0" in report


def test_render_console_with_errors():
    result = ScanResult(
        account_id="123456789012",
        started_at=datetime.now(UTC),
        errors=["S3: example-bucket: AccessDenied"],
    )

    report = render_console(result)

    assert "COLLECTION / SCAN ERRORS" in report
    assert "AccessDenied" in report
