import pytest

from cloudguard.models import Severity, Status
from cloudguard.rules.s3.public_access import S3PublicAccessRule

ALL_ENABLED = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def make_resource(configuration):
    return {
        "bucket_name": "test-bucket",
        "block_public_access": configuration,
    }


def test_all_public_access_settings_enabled():
    rule = S3PublicAccessRule()

    findings = rule.evaluate(
        [make_resource(ALL_ENABLED)],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.PASS
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].rule_id == "CG-S3-001"
    assert findings[0].remediation == "No action required."


def test_one_public_access_setting_disabled():
    rule = S3PublicAccessRule()

    configuration = ALL_ENABLED.copy()
    configuration["BlockPublicPolicy"] = False

    findings = rule.evaluate(
        [make_resource(configuration)],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert "BlockPublicPolicy" in findings[0].description
    assert findings[0].remediation != "No action required."


def test_multiple_public_access_settings_disabled():
    rule = S3PublicAccessRule()

    configuration = ALL_ENABLED.copy()
    configuration["BlockPublicAcls"] = False
    configuration["RestrictPublicBuckets"] = False

    findings = rule.evaluate(
        [make_resource(configuration)],
        "us-east-1",
    )

    assert findings[0].status == Status.FAIL
    assert "BlockPublicAcls" in findings[0].description
    assert "RestrictPublicBuckets" in findings[0].description


def test_missing_configuration_returns_error():
    rule = S3PublicAccessRule()

    findings = rule.evaluate(
        [make_resource(None)],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.ERROR


def test_missing_setting_raises_value_error():
    rule = S3PublicAccessRule()

    configuration = ALL_ENABLED.copy()
    del configuration["RestrictPublicBuckets"]

    with pytest.raises(ValueError, match="RestrictPublicBuckets"):
        rule.evaluate(
            [make_resource(configuration)],
            "us-east-1",
        )


def test_invalid_setting_type_raises_value_error():
    rule = S3PublicAccessRule()

    configuration = ALL_ENABLED.copy()
    configuration["BlockPublicAcls"] = "true"

    with pytest.raises(ValueError, match="BlockPublicAcls"):
        rule.evaluate(
            [make_resource(configuration)],
            "us-east-1",
        )


def test_empty_resources_returns_empty_findings():
    rule = S3PublicAccessRule()

    findings = rule.evaluate([], "us-east-1")

    assert findings == []


def test_public_access_configuration_unavailable():
    rule = S3PublicAccessRule()

    findings = rule.evaluate(
        [make_resource(None)],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.ERROR
    assert "Unable to determine public access configuration" in (
        findings[0].description
    )
    assert "Verify AWS permissions" in findings[0].remediation
