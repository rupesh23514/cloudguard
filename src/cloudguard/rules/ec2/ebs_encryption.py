
from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class EBSVolumeEncryptionRule(Rule):
    """Detect EBS volumes that do not have encryption enabled."""

    rule_id: ClassVar[str] = "CG-EC2-002"
    title: ClassVar[str] = "EBS volume encryption is disabled"
    severity: ClassVar[Severity] = Severity.MEDIUM
    service: ClassVar[str] = "ec2"

    description: ClassVar[str] = (
        "Checks whether Amazon EBS volumes have encryption enabled "
        "at rest."
    )

    remediation: ClassVar[str] = (
        "Enable encryption for EBS volumes. For existing unencrypted "
        "volumes, create an encrypted snapshot and restore it as an "
        "encrypted volume."
    )

    compliance: ClassVar[list[str]] = [
        "CIS AWS Foundations Benchmark 2.2.1"
    ]

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:
        """Evaluate EBS volume encryption settings."""

        findings = []

        for resource in resources:
            if resource.get("resource_type") != "ebs_volume":
                continue

            volume_id = resource.get("volume_id")

            if not isinstance(volume_id, str) or not volume_id:
                raise ValueError(
                    "EBS volume must have a valid volume_id"
                )

            encrypted = resource.get("encrypted")

            if not isinstance(encrypted, bool):
                raise TypeError(
                    f"Invalid encryption status for EBS volume {volume_id}"
                )

            if encrypted:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        status=Status.PASS,
                        service=self.service,
                        region=region,
                        resource_id=volume_id,
                        description=(
                            f"EBS volume {volume_id} has encryption enabled."
                        ),
                        remediation="No action required.",
                        compliance=self.compliance,
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        status=Status.FAIL,
                        service=self.service,
                        region=region,
                        resource_id=volume_id,
                        description=(
                            f"EBS volume {volume_id} does not have "
                            "encryption enabled."
                        ),
                        remediation=self.remediation,
                        compliance=self.compliance,
                    )
                )

        return findings
