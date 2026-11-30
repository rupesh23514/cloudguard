
from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class S3EncryptionRule(Rule):
    rule_id: ClassVar[str] = "CG-S3-002"
    title: ClassVar[str] = "S3 bucket encryption disabled"
    severity: ClassVar[Severity] = Severity.MEDIUM
    service: ClassVar[str] = "s3"

    description: ClassVar[str] = (
        "Checks whether an S3 bucket has default server-side encryption enabled."
    )

    remediation: ClassVar[str] = (
        "Enable default server-side encryption for the S3 bucket."
    )

    compliance: ClassVar[list[str]] = [
        "CIS AWS Foundations Benchmark 2.1.1"
    ]

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:

        findings = []

        for resource in resources:
            bucket_name = resource["bucket_name"]
            encryption_enabled = resource["encryption_enabled"]

            if encryption_enabled is None:
                status = Status.ERROR
                description = (
                    f"Unable to determine encryption status for bucket "
                    f"{bucket_name}."
                )
                remediation = (
                    "Verify AWS permissions and retry the encryption check."
                )

            elif not isinstance(encryption_enabled, bool):
                raise TypeError(
                    f"Invalid encryption status for bucket: {bucket_name}"
                )

            elif encryption_enabled:
                status = Status.PASS
                description = (
                    f"Bucket {bucket_name} has default encryption enabled."
                )
                remediation = "No action required."

            else:
                status = Status.FAIL
                description = (
                    f"Bucket {bucket_name} does not have default encryption."
                )
                remediation = self.remediation

            finding = Finding(
                rule_id=self.rule_id,
                title=self.title,
                severity=self.severity,
                status=status,
                service=self.service,
                region=region,
                resource_id=bucket_name,
                description=description,
                remediation=remediation,
                compliance=self.compliance,
            )

            findings.append(finding)

        return findings
