from datetime import UTC, datetime
from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule
from cloudguard.utils.timestamps import parse_timestamp


@register_rule
class RootAccountUsageRule(Rule):
    """Detect root access keys or recent root console sign-ins."""

    rule_id: ClassVar[str] = "CG-IAM-003"
    title: ClassVar[str] = "Root account has access keys or recent use"
    severity: ClassVar[Severity] = Severity.CRITICAL
    service: ClassVar[str] = "iam"

    description: ClassVar[str] = (
        "Checks that the root user has no active access keys and has not "
        "signed in during the last 90 days."
    )

    remediation: ClassVar[str] = (
        "Delete all root access keys, enable MFA on the root user, and use "
        "IAM users or roles for everyday administration."
    )

    compliance: ClassVar[list[str]] = [
        "CIS AWS Foundations Benchmark 1.4",
        "CIS AWS Foundations Benchmark 1.7",
    ]

    RECENT_USE_DAYS: ClassVar[int] = 90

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
            if resource.get("resource_type") != "root_account":
                continue

            problems = []

            if resource.get("access_keys_active"):
                problems.append("has active access keys")

            last_used = parse_timestamp(resource.get("password_last_used"))
            if last_used is not None:
                days = (now - last_used).days
                if days <= self.RECENT_USE_DAYS:
                    problems.append(f"signed in {days} days ago")

            if problems:
                status = Status.FAIL
                description = "The root user " + " and ".join(problems) + "."
            else:
                status = Status.PASS
                description = (
                    "The root user has no active access keys and no recent "
                    "sign-ins."
                )

            findings.append(
                self.make_finding(
                    status=status,
                    region=region,
                    resource_id="root",
                    description=description,
                )
            )

        return findings
