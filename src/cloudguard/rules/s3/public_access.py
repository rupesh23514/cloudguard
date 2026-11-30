from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class S3PublicAccessRule(Rule):
    rule_id: ClassVar[str] = "CG-S3-001"
    title: ClassVar[str] = "S3 bucket public access protection disabled"
    severity: ClassVar[Severity] = Severity.CRITICAL
    service: ClassVar[str] = "s3"

    description: ClassVar[str] = (
        "Checks whether all four S3 Block Public Access settings are enabled."
    )

    remediation: ClassVar[str] = (
        "Enable all four S3 Block Public Access settings for the bucket."
    )

    compliance: ClassVar[list[str]] = ["CIS AWS Foundations Benchmark 2.1.4"]

    REQUIRED_SETTINGS: ClassVar[list[str]] = [
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    ]

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:

        findings = []

        for resource in resources:
            bucket_name = resource["bucket_name"]
            configuration = resource["block_public_access"]

            if configuration is None:
                status = Status.ERROR
                description = (
                    f"Unable to determine public access configuration "
                    f"for bucket {bucket_name}."
                )
                remediation = (
                    "Verify AWS permissions and retry the public access check."
                )

            elif not isinstance(configuration, dict):
                raise TypeError(
                    f"Invalid public access configuration for bucket: {bucket_name}"
                )

            else:
                missing_settings = [
                    setting
                    for setting in self.REQUIRED_SETTINGS
                    if not isinstance(configuration.get(setting), bool)
                ]

                if missing_settings:
                    raise ValueError(
                        f"Missing or invalid public access settings for "
                        f"bucket {bucket_name}: "
                        f"{', '.join(missing_settings)}"
                    )

                disabled_settings = [
                    setting
                    for setting in self.REQUIRED_SETTINGS
                    if configuration[setting] is False
                ]

                if disabled_settings:
                    status = Status.FAIL
                    description = (
                        f"Bucket {bucket_name} has disabled public access "
                        f"protections: {', '.join(disabled_settings)}."
                    )
                    remediation = self.remediation

                else:
                    status = Status.PASS
                    description = (
                        f"Bucket {bucket_name} has all four Block Public "
                        "Access settings enabled."
                    )
                    remediation = "No action required."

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
