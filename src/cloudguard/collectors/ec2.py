
from typing import Any

from botocore.exceptions import ClientError

from cloudguard.collectors.base import Collector
from cloudguard.models import CollectionError, CollectionResult


class EC2Collector(Collector):
    """Collect EC2 security groups and EBS volume configurations."""

    service = "ec2"
    is_global = False

    def collect(
        self,
        session: Any,
        region: str | None = None,
    ) -> CollectionResult:
        """
        Collect security groups and EBS volumes for an AWS region.

        Collection failures are recorded without preventing the other
        resource type from being collected.
        """
        ec2 = session.client("ec2", region_name=region)
        result = CollectionResult()

        self._collect_security_groups(ec2, result)
        self._collect_ebs_volumes(ec2, result)
        self._collect_elastic_ips(ec2, result)

        return result

    def _collect_elastic_ips(
        self,
        ec2: Any,
        result: CollectionResult,
    ) -> None:
        """Collect Elastic IP addresses and whether they are in use."""
        try:
            # describe_addresses is not paginated.
            for address in ec2.describe_addresses().get("Addresses", []):
                result.resources.append(
                    {
                        "resource_type": "elastic_ip",
                        "allocation_id": address.get("AllocationId"),
                        "public_ip": address.get("PublicIp"),
                        "association_id": address.get("AssociationId"),
                    }
                )

        except ClientError as error:
            details = error.response.get("Error", {})
            code = details.get("Code", "Unknown")
            message = details.get("Message", str(error))

            result.errors.append(
                CollectionError(
                    service=self.service,
                    resource_id="elastic_ips",
                    operation="describe_addresses",
                    message=f"{code}: {message}",
                )
            )

    def _collect_security_groups(
        self,
        ec2: Any,
        result: CollectionResult,
    ) -> None:
        """Collect security groups and their inbound permissions."""
        try:
            paginator = ec2.get_paginator("describe_security_groups")

            for page in paginator.paginate():
                for group in page.get("SecurityGroups", []):
                    result.resources.append(
                        {
                            "resource_type": "security_group",
                            "group_id": group.get("GroupId"),
                            "group_name": group.get("GroupName"),
                            "vpc_id": group.get("VpcId"),
                            "ip_permissions": group.get(
                                "IpPermissions", []
                            ),
                        }
                    )

        except ClientError as error:
            details = error.response.get("Error", {})
            code = details.get("Code", "Unknown")
            message = details.get("Message", str(error))

            result.errors.append(
                CollectionError(
                    service=self.service,
                    resource_id="security_groups",
                    operation="describe_security_groups",
                    message=f"{code}: {message}",
                )
            )

    def _collect_ebs_volumes(
        self,
        ec2: Any,
        result: CollectionResult,
    ) -> None:
        """Collect EBS volumes and their encryption configurations."""
        try:
            paginator = ec2.get_paginator("describe_volumes")

            for page in paginator.paginate():
                for volume in page.get("Volumes", []):
                    attachments = volume.get("Attachments", [])

                    result.resources.append(
                        {
                            "resource_type": "ebs_volume",
                            "volume_id": volume.get("VolumeId"),
                            "encrypted": volume.get("Encrypted"),
                            "state": volume.get("State"),
                            "availability_zone": volume.get(
                                "AvailabilityZone"
                            ),
                            "attached_instance_ids": [
                                attachment.get("InstanceId")
                                for attachment in attachments
                            ],
                        }
                    )

        except ClientError as error:
            details = error.response.get("Error", {})
            code = details.get("Code", "Unknown")
            message = details.get("Message", str(error))

            result.errors.append(
                CollectionError(
                    service=self.service,
                    resource_id="ebs_volumes",
                    operation="describe_volumes",
                    message=f"{code}: {message}",
                )
            )

