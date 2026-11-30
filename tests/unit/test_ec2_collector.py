
from unittest.mock import Mock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudguard.collectors.ec2 import EC2Collector


@pytest.fixture
def aws_session():
    """Create a mocked AWS session."""
    with mock_aws():
        yield boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            region_name="us-east-1",
        )


@pytest.fixture
def collector():
    """Create an EC2 collector instance."""
    return EC2Collector()


def test_collect_default_security_group_only(collector, aws_session):
    """Verify collection when no custom resources are created."""
    result = collector.collect(aws_session, "us-east-1")

    security_groups = [
        resource
        for resource in result.resources
        if resource["resource_type"] == "security_group"
    ]

    volumes = [
        resource
        for resource in result.resources
        if resource["resource_type"] == "ebs_volume"
    ]

    # Moto automatically creates a default security group.
    assert len(security_groups) >= 1
    assert all(
        group["group_name"] == "default"
        for group in security_groups
    )

    assert volumes == []
    assert result.errors == []


def test_collect_security_groups(collector, aws_session):
    """Verify security group collection and inbound permissions."""
    ec2 = aws_session.client("ec2", region_name="us-east-1")

    response = ec2.create_security_group(
        GroupName="test-web-server",
        Description="Test security group",
    )

    group_id = response["GroupId"]

    ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [
                    {
                        "CidrIp": "0.0.0.0/0",
                        "Description": "Public SSH",
                    }
                ],
            }
        ],
    )

    result = collector.collect(aws_session, "us-east-1")

    security_groups = [
        resource
        for resource in result.resources
        if resource["resource_type"] == "security_group"
    ]

    # Find the specific group created by this test.
    test_group = next(
        (
            group
            for group in security_groups
            if group["group_id"] == group_id
        ),
        None,
    )

    assert test_group is not None

    assert test_group["group_name"] == "test-web-server"
    assert len(test_group["ip_permissions"]) == 1

    permission = test_group["ip_permissions"][0]

    assert permission["IpProtocol"] == "tcp"
    assert permission["FromPort"] == 22
    assert permission["ToPort"] == 22

    assert permission["IpRanges"][0]["CidrIp"] == "0.0.0.0/0"

    assert result.errors == []


def test_collect_ebs_volumes(collector, aws_session):
    """Verify EBS volume collection and encryption information."""
    ec2 = aws_session.client("ec2", region_name="us-east-1")

    response = ec2.create_volume(
        AvailabilityZone="us-east-1a",
        Size=10,
        VolumeType="gp3",
        Encrypted=False,
    )

    volume_id = response["VolumeId"]

    result = collector.collect(aws_session, "us-east-1")

    volumes = [
        resource
        for resource in result.resources
        if resource["resource_type"] == "ebs_volume"
    ]

    assert len(volumes) == 1

    volume = volumes[0]

    assert volume["volume_id"] == volume_id
    assert volume["encrypted"] is False
    assert volume["state"] == "available"
    assert volume["availability_zone"] == "us-east-1a"
    assert volume["attached_instance_ids"] == []

    assert result.errors == []


def test_collect_multiple_resource_types(collector, aws_session):
    """Verify that both resource types are collected."""
    ec2 = aws_session.client("ec2", region_name="us-east-1")

    ec2.create_security_group(
        GroupName="test-group",
        Description="Test group",
    )

    ec2.create_volume(
        AvailabilityZone="us-east-1a",
        Size=10,
        VolumeType="gp3",
        Encrypted=True,
    )

    result = collector.collect(aws_session, "us-east-1")

    resource_types = {
        resource["resource_type"]
        for resource in result.resources
    }

    assert "security_group" in resource_types
    assert "ebs_volume" in resource_types
    assert result.errors == []


def test_security_group_collection_error_does_not_stop_volume_collection(
    collector,
):
    """Verify that a security group API failure does not stop EBS collection."""
    ec2 = Mock()

    security_group_paginator = Mock()
    security_group_paginator.paginate.side_effect = ClientError(
        {
            "Error": {
                "Code": "UnauthorizedOperation",
                "Message": "Access denied",
            }
        },
        "DescribeSecurityGroups",
    )

    volume_paginator = Mock()
    volume_paginator.paginate.return_value = [
        {
            "Volumes": [
                {
                    "VolumeId": "vol-test123",
                    "Encrypted": False,
                    "State": "available",
                    "AvailabilityZone": "us-east-1a",
                    "Attachments": [],
                }
            ]
        }
    ]

    def get_paginator(operation):
        if operation == "describe_security_groups":
            return security_group_paginator

        if operation == "describe_volumes":
            return volume_paginator

        raise ValueError(f"Unexpected operation: {operation}")

    ec2.get_paginator.side_effect = get_paginator
    ec2.describe_addresses.return_value = {"Addresses": []}

    session = Mock()
    session.client.return_value = ec2

    result = collector.collect(session, "us-east-1")

    assert len(result.errors) == 1

    error = result.errors[0]

    assert error.service == "ec2"
    assert error.resource_id == "security_groups"
    assert error.operation == "describe_security_groups"
    assert "UnauthorizedOperation" in error.message

    assert len(result.resources) == 1

    volume = result.resources[0]

    assert volume["resource_type"] == "ebs_volume"
    assert volume["volume_id"] == "vol-test123"
