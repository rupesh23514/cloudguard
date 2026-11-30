from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class CloudTrailMultiRegionRule(Rule):
    """Detect accounts without an active multi-region CloudTrail trail."""

    rule_id: ClassVar[str] = "CG-CT-001"
    title: ClassVar[str] = "CloudTrail not enabled in all regions"
    severity: ClassVar[Severity] = Severity.HIGH
    service: ClassVar[str] = "cloudtrail"

    description: ClassVar[str] = (
        "Checks for at least one multi-region trail that is logging and "
        "records all read and write management events."
    )

    remediation: ClassVar[str] = (
        "Create or update a trail that applies to all regions, records Read "
        "and Write management events, and has logging turned on."
    )

    compliance: ClassVar[list[str]] = ["CIS AWS Foundations Benchmark 3.1"]

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:
        findings = []

        for resource in resources:
            if resource.get("resource_type") != "cloudtrail_account":
                continue

            trails = resource.get("trails", [])
            compliant = sorted(
                trail["name"]
                for trail in trails
                if trail.get("is_multi_region")
                and trail.get("is_logging") is True
                and trail.get("management_events_all") is True
            )

            remediation = None

            if compliant:
                status = Status.PASS
                description = (
                    "Multi-region trail(s) logging all management events: "
                    f"{', '.join(compliant)}."
                )
            elif not resource.get("complete", True):
                status = Status.ERROR
                description = (
                    "Unable to read every trail's status, so multi-region "
                    "coverage could not be confirmed."
                )
                remediation = "Verify CloudTrail permissions and retry."
            elif not trails:
                status = Status.FAIL
                description = "No CloudTrail trails exist."
            else:
                status = Status.FAIL
                description = (
                    "No trail is multi-region, logging, and recording all "
                    "management events."
                )

            findings.append(
                self.make_finding(
                    status=status,
                    region=region,
                    resource_id="cloudtrail",
                    description=description,
                    remediation=remediation,
                )
            )

        return findings
