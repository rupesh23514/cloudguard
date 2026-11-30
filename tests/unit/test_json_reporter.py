
import json
from datetime import UTC, datetime

from cloudguard.models import Finding, ScanResult, Severity, Status
from cloudguard.reporters.json_reporter import render_json


def test_render_json_with_findings():
    result = ScanResult(
        account_id="123456789012",
        started_at=datetime(2026, 11, 29, 9, 0, tzinfo=UTC),
        finished_at=datetime(2026, 11, 29, 9, 5, tzinfo=UTC),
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
        errors=[],
    )

    report = json.loads(render_json(result))

    assert report["account_id"] == "123456789012"
    assert report["summary"]["total_findings"] == 1
    assert report["summary"]["failed_checks"] == 1
    assert report["findings"][0]["rule_id"] == "CG-S3-002"
    assert report["findings"][0]["severity"] == "medium"
    assert report["findings"][0]["status"] == "fail"


def test_render_json_without_findings():
    result = ScanResult(
        account_id="123456789012",
        started_at=datetime(2026, 11, 29, 9, 0, tzinfo=UTC),
        finished_at=None,
    )

    report = json.loads(render_json(result))

    assert report["summary"]["total_findings"] == 0
    assert report["summary"]["passed_checks"] == 0
    assert report["summary"]["failed_checks"] == 0
    assert report["findings"] == []
    assert report["errors"] == []
    assert report["finished_at"] is None


def test_render_json_includes_collection_errors():
    result = ScanResult(
        account_id="123456789012",
        started_at=datetime(2026, 11, 29, 9, 0, tzinfo=UTC),
        errors=["S3: example-bucket: AccessDenied"],
    )

    report = json.loads(render_json(result))

    assert report["summary"]["collection_errors"] == 1
    assert report["errors"] == ["S3: example-bucket: AccessDenied"]
