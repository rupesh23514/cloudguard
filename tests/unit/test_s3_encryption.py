
from cloudguard.models import Severity, Status
from cloudguard.rules.registry import get_all_rules, get_rule
from cloudguard.rules.s3.encryption import S3EncryptionRule


def test_encryption_enabled():
    rule = S3EncryptionRule()

    resources = [
        {
            "bucket_name": "company-backups",
            "encryption_enabled": True,
        }
    ]

    findings = rule.evaluate(resources, "global")

    assert len(findings) == 1
    assert findings[0].status == Status.PASS
    assert findings[0].severity == Severity.MEDIUM


def test_encryption_disabled():
    rule = S3EncryptionRule()

    resources = [
        {
            "bucket_name": "company-uploads",
            "encryption_enabled": False,
        }
    ]

    findings = rule.evaluate(resources, "global")

    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert findings[0].resource_id == "company-uploads"


def test_multiple_buckets():
    rule = S3EncryptionRule()

    resources = [
        {
            "bucket_name": "bucket-one",
            "encryption_enabled": True,
        },
        {
            "bucket_name": "bucket-two",
            "encryption_enabled": False,
        },
    ]

    findings = rule.evaluate(resources, "global")

    assert len(findings) == 2
    assert findings[0].status == Status.PASS
    assert findings[1].status == Status.FAIL


def test_rule_registration():
    registered_rule = get_rule("CG-S3-002")

    assert registered_rule == S3EncryptionRule
    assert S3EncryptionRule in get_all_rules()



def test_encryption_unavailable():
    rule = S3EncryptionRule()

    resources = [
        {
            "bucket_name": "test-bucket",
            "encryption_enabled": None,
        }
    ]

    findings = rule.evaluate(resources, "us-east-1")

    assert len(findings) == 1
    assert findings[0].status == Status.ERROR
    assert "Unable to determine encryption status" in findings[0].description
    assert "Verify AWS permissions" in findings[0].remediation

