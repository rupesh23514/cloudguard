from datetime import UTC, datetime
from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule
from cloudguard.utils.timestamps import parse_timestamp


@register_rule
class IAMAccessKeyRotationRule(Rule):
    """Detect active IAM access keys that have not been rotated recently."""

    rule_id: ClassVar[str] = "CG-IAM-002"
    title: ClassVar[str] = "IAM access key older than 90 days"
    severity: ClassVar[Severity] = Severity.MEDIUM
    service: ClassVar[str] = "iam"

    description: ClassVar[str] = (
        "Checks whether active IAM access keys were rotated within the "
        "last 90 days."
    )

    remediation: ClassVar[str] = (
        "Create a new access key, update applications to use it, then "
        "deactivate and delete the old key. Prefer IAM roles where possible."
    )

    compliance: ClassVar[list[str]] = ["CIS AWS Foundations Benchmark 1.14"]

    MAX_AGE_DAYS: ClassVar[int] = 90

    def __init__(self, now: datetime | None = None) -> None:
        self._now = now

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:
        now = self._now or datetime.now(UTC)
        findings = []

        for resource in resources:
            if resource.get("resource_type") != "iam_user":
                continue

            user = resource["user_name"]

            for key in resource.get("access_keys", []):
                if not key.get("active"):
                    continue

                number = key["key_number"]
                resource_id = f"{user}/access_key_{number}"
                rotated = parse_timestamp(key.get("last_rotated"))

                if rotated is None:
                    findings.append(
                        self.make_finding(
                            status=Status.ERROR,
                            region=region,
                            resource_id=resource_id,
                            description=(
                                f"Unable to determine when access key {number} "
                                f"of user {user} was last rotated."
                            ),
                            remediation="Verify IAM permissions and retry.",
                        )
                    )
                    continue

                age_days = (now - rotated).days
                too_old = age_days > self.MAX_AGE_DAYS
                verdict = "exceeds" if too_old else "is within"

                findings.append(
                    self.make_finding(
                        status=Status.FAIL if too_old else Status.PASS,
                        region=region,
                        resource_id=resource_id,
                        description=(
                            f"Access key {number} of user {user} is {age_days} "
                            f"days old and {verdict} the "
                            f"{self.MAX_AGE_DAYS}-day limit."
                        ),
                    )
                )

        return findings
