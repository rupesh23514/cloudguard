
from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class S3VersioningRule(Rule):
    rule_id: ClassVar[str] = "CG-S3-003"
    title: ClassVar[str] = "S3 bucket versioning disabled"
    severity: ClassVar[Severity] = Severity.LOW
    service: ClassVar[str] = "s3"

    description: ClassVar[str] = (
        "Checks whether S3 bucket versioning is enabled."
    )

    remediation: ClassVar[str] = (
        "Enable versioning for the S3 bucket."
    )

    compliance: ClassVar[list[str]] = []

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:

        findings = []

        for resource in resources:
            bucket_name = resource["bucket_name"]
            versioning_status = resource["versioning_status"]
            versioning_error = resource.get("versioning_error", False)

            if not isinstance(versioning_error, bool):
                raise TypeError(
                    f"Invalid versioning error flag for bucket: {bucket_name}"
                )

            if versioning_error:
                status = Status.ERROR
                description = (
                    f"Unable to determine versioning status "
                    f"for bucket {bucket_name}."
                )
                remediation = (
                    "Verify AWS permissions and retry the versioning check."
                )

            elif versioning_status == "Enabled":
                status = Status.PASS
                description = (
                    f"Bucket {bucket_name} has versioning enabled."
                )
                remediation = "No action required."

            elif versioning_status in (None, "Suspended"):
                status = Status.FAIL

                if versioning_status is None:
                    description = (
                        f"Bucket {bucket_name} does not have versioning enabled."
                    )
                else:
                    description = (
                        f"Versioning is suspended for bucket {bucket_name}."
                    )

                remediation = self.remediation

            else:
                raise ValueError(
                    f"Invalid versioning status for bucket "
                    f"{bucket_name}: {versioning_status}"
                )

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
