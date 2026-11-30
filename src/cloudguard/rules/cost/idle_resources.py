from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class IdleResourcesRule(Rule):
    """Detect unattached EBS volumes and unassociated Elastic IPs."""

    rule_id: ClassVar[str] = "CG-COST-001"
    title: ClassVar[str] = "Unattached EBS volume or idle Elastic IP"
    severity: ClassVar[Severity] = Severity.LOW
    service: ClassVar[str] = "ec2"

    description: ClassVar[str] = (
        "Checks for EBS volumes not attached to any instance and Elastic "
        "IPs not associated with any resource. Both incur charges."
    )

    remediation: ClassVar[str] = (
        "Snapshot and delete unused volumes; release unused Elastic IPs."
    )

    compliance: ClassVar[list[str]] = []

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:
        findings = []

        for resource in resources:
            resource_type = resource.get("resource_type")

            if resource_type == "ebs_volume":
                resource_id = resource["volume_id"]
                idle = resource.get("state") == "available"
                label = f"EBS volume {resource_id}"
                idle_text = "is not attached to any instance"

            elif resource_type == "elastic_ip":
                resource_id = resource.get("allocation_id") or resource["public_ip"]
                idle = not resource.get("association_id")
                label = f"Elastic IP {resource.get('public_ip')}"
                idle_text = "is not associated with any resource"

            else:
                continue

            findings.append(
                self.make_finding(
                    status=Status.FAIL if idle else Status.PASS,
                    region=region,
                    resource_id=resource_id,
                    description=f"{label} {idle_text if idle else 'is in use'}.",
                )
            )

        return findings
