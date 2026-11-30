
import pytest

from cloudguard.models import Severity, Status
from cloudguard.rules.s3.versioning import S3VersioningRule


def make_resource(versioning_status):
    return {
        "bucket_name": "test-bucket",
        "versioning_status": versioning_status,
    }


def test_versioning_enabled():
    rule = S3VersioningRule()

    findings = rule.evaluate(
        [make_resource("Enabled")],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.PASS
    assert findings[0].severity == Severity.LOW
    assert findings[0].rule_id == "CG-S3-003"
    assert findings[0].remediation == "No action required."


def test_versioning_suspended():
    rule = S3VersioningRule()

    findings = rule.evaluate(
        [make_resource("Suspended")],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert "suspended" in findings[0].description.lower()
    assert findings[0].remediation == rule.remediation


def test_versioning_never_enabled():
    rule = S3VersioningRule()

    findings = rule.evaluate(
        [make_resource(None)],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert "does not have versioning enabled" in findings[0].description
    assert findings[0].remediation == rule.remediation


def test_invalid_versioning_status():
    rule = S3VersioningRule()

    with pytest.raises(ValueError, match="Invalid versioning status"):
        rule.evaluate(
            [make_resource("InvalidStatus")],
            "us-east-1",
        )


def test_empty_resources():
    rule = S3VersioningRule()

    findings = rule.evaluate([], "us-east-1")

    assert findings == []

