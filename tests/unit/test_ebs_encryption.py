
import pytest

from cloudguard.models import Severity, Status
from cloudguard.rules.ec2.ebs_encryption import EBSVolumeEncryptionRule


@pytest.fixture
def rule():
    return EBSVolumeEncryptionRule()


def make_volume(volume_id="vol-test123", encrypted=True):
    """Create normalized EBS volume data."""
    return {
        "resource_type": "ebs_volume",
        "volume_id": volume_id,
        "encrypted": encrypted,
    }


def test_encrypted_volume_passes(rule):
    findings = rule.evaluate(
        [make_volume(encrypted=True)],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.PASS
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].resource_id == "vol-test123"
    assert "encryption enabled" in findings[0].description


def test_unencrypted_volume_fails(rule):
    findings = rule.evaluate(
        [make_volume(encrypted=False)],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].resource_id == "vol-test123"
    assert "does not have encryption enabled" in findings[0].description


def test_multiple_volumes_are_evaluated(rule):
    resources = [
        make_volume("vol-encrypted", True),
        make_volume("vol-unencrypted", False),
    ]

    findings = rule.evaluate(resources, "us-east-1")

    assert len(findings) == 2

    results = {
        finding.resource_id: finding.status
        for finding in findings
    }

    assert results["vol-encrypted"] == Status.PASS
    assert results["vol-unencrypted"] == Status.FAIL


def test_empty_resource_list_returns_no_findings(rule):
    findings = rule.evaluate([], "us-east-1")

    assert findings == []


def test_unrelated_resource_type_is_ignored(rule):
    resources = [
        {
            "resource_type": "security_group",
            "group_id": "sg-test123",
        }
    ]

    findings = rule.evaluate(resources, "us-east-1")

    assert findings == []


def test_invalid_volume_id_raises_value_error(rule):
    resource = make_volume(volume_id="", encrypted=True)

    with pytest.raises(ValueError, match="valid volume_id"):
        rule.evaluate([resource], "us-east-1")


@pytest.mark.parametrize("encrypted", [None, "true", 1, 0])
def test_invalid_encryption_value_raises_type_error(rule, encrypted):
    resource = make_volume(encrypted=encrypted)

    with pytest.raises(TypeError, match="Invalid encryption status"):
        rule.evaluate([resource], "us-east-1")


def test_finding_contains_correct_region(rule):
    findings = rule.evaluate(
        [make_volume(encrypted=False)],
        "ap-south-1",
    )

    assert findings[0].region == "ap-south-1"


def test_finding_contains_remediation(rule):
    findings = rule.evaluate(
        [make_volume(encrypted=False)],
        "us-east-1",
    )

    assert "Enable encryption" in findings[0].remediation


def test_finding_contains_compliance_mapping(rule):
    findings = rule.evaluate(
        [make_volume(encrypted=False)],
        "us-east-1",
    )

    assert findings[0].compliance == [
        "CIS AWS Foundations Benchmark 2.2.1"
    ]
