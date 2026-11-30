from datetime import UTC, datetime

from cloudguard.models import Finding, ScanResult, Severity, Status
from cloudguard.reporters.html_reporter import render_html


def test_render_html_with_findings():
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

    report = render_html(result)

    assert "<!DOCTYPE html>" in report
    assert "CloudGuard Security Report" in report
    assert "123456789012" in report
    assert "CG-S3-002" in report
    assert "example-bucket" in report
    assert "MEDIUM" in report
    assert "FAIL" in report


def test_render_html_without_findings():
    result = ScanResult(
        account_id="123456789012",
        started_at=datetime.now(UTC),
    )

    report = render_html(result)

    assert "No findings detected." in report
    assert "Total Findings" in report


def test_render_html_escapes_untrusted_values():
    result = ScanResult(
        account_id="123456789012",
        started_at=datetime.now(UTC),
        errors=["<script>alert('test')</script>"],
    )

    report = render_html(result)

    # The report ships its own filter script, so check the payload itself.
    assert "<script>alert('test')</script>" not in report
    assert "&lt;script&gt;alert(&#x27;test&#x27;)&lt;/script&gt;" in report
    assert report.count("<script>") == 1
