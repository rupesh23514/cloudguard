
import boto3
import pytest
from moto import mock_aws

from cloudguard.collectors.ec2 import EC2Collector
from cloudguard.engine.orchestrator import ScanOrchestrator
from cloudguard.models import Status
from cloudguard.rules.ec2.ebs_encryption import (
    EBSVolumeEncryptionRule,
)
from cloudguard.rules.ec2.security_groups import (
    EC2SecurityGroupRule,
)


@pytest.fixture
def moto_ec2_session():
    """Create a mocked AWS session for EC2 integration tests."""

    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        yield session


def create_security_group(ec2, name):
    """Create an EC2 security group and return its ID."""

    response = ec2.create_security_group(
        GroupName=name,
        Description=f"Integration test security group: {name}",
    )

    return response["GroupId"]


def create_ebs_volume(ec2, encrypted):
    """Create an EBS volume and return its ID."""

    response = ec2.create_volume(
        AvailabilityZone="us-east-1a",
        Size=1,
        VolumeType="gp3",
        Encrypted=encrypted,
    )

    return response["VolumeId"]


def run_ec2_scan(session):
    """Execute the real CloudGuard EC2 scanning pipeline."""

    orchestrator = ScanOrchestrator(
        session=session,
        collectors=[
            EC2Collector(),
        ],
        rules=[
            EC2SecurityGroupRule(),
            EBSVolumeEncryptionRule(),
        ],
    )

    return orchestrator.run_scan(
        regions=["us-east-1"],
    )


def test_ec2_pipeline_detects_security_issues(moto_ec2_session):
    """Detect publicly exposed ports and unencrypted EBS volumes."""

    ec2 = moto_ec2_session.client(
        "ec2",
        region_name="us-east-1",
    )

    # Create a security group with publicly exposed SSH.
    public_group_id = create_security_group(
        ec2,
        "cloudguard-public-ssh",
    )

    ec2.authorize_security_group_ingress(
        GroupId=public_group_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [
                    {"CidrIp": "0.0.0.0/0"},
                ],
            }
        ],
    )

    # Create a security group with restricted SSH access.
    restricted_group_id = create_security_group(
        ec2,
        "cloudguard-restricted-ssh",
    )

    ec2.authorize_security_group_ingress(
        GroupId=restricted_group_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [
                    {"CidrIp": "203.0.113.0/24"},
                ],
            }
        ],
    )

    # Create an unencrypted EBS volume.
    unencrypted_volume_id = create_ebs_volume(
        ec2,
        encrypted=False,
    )

    # Create an encrypted EBS volume.
    encrypted_volume_id = create_ebs_volume(
        ec2,
        encrypted=True,
    )

    # Execute the complete CloudGuard pipeline.
    result = run_ec2_scan(moto_ec2_session)

    # Collection and rule evaluation should complete successfully.
    assert result.errors == []

    # Find the results for the resources created above.
    findings = {
        (finding.rule_id, finding.resource_id): finding
        for finding in result.findings
    }

    # ----------------------------------------------
    # SECURITY GROUP RULE ASSERTIONS
    # ----------------------------------------------

    public_ssh_finding = findings[
        ("CG-EC2-001", public_group_id)
    ]

    restricted_ssh_finding = findings[
        ("CG-EC2-001", restricted_group_id)
    ]

    assert public_ssh_finding.status == Status.FAIL
    assert restricted_ssh_finding.status == Status.PASS

    # ----------------------------------------------
    # EBS ENCRYPTION RULE ASSERTIONS
    # ----------------------------------------------

    unencrypted_finding = findings[
        ("CG-EC2-002", unencrypted_volume_id)
    ]

    encrypted_finding = findings[
        ("CG-EC2-002", encrypted_volume_id)
    ]

    assert unencrypted_finding.status == Status.FAIL
    assert encrypted_finding.status == Status.PASS


def test_ec2_pipeline_returns_account_information(moto_ec2_session):
    """Verify that the orchestrator identifies the mocked AWS account."""

    result = run_ec2_scan(moto_ec2_session)

    assert result.account_id
    assert result.account_id.isdigit()

    assert result.started_at is not None
    assert result.finished_at is not None

    assert result.finished_at >= result.started_at
