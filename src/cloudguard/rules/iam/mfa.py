from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class IAMConsoleUserMFARule(Rule):
    """Detect IAM users who can sign in to the console without MFA."""

    rule_id: ClassVar[str] = "CG-IAM-001"
    title: ClassVar[str] = "IAM console user without MFA"
    severity: ClassVar[Severity] = Severity.HIGH
    service: ClassVar[str] = "iam"

    description: ClassVar[str] = (
        "Checks whether every IAM user with a console password has "
        "multi-factor authentication enabled."
    )

    remediation: ClassVar[str] = (
        "Enable a virtual or hardware MFA device for the user, or remove "
        "the console password if the user only needs programmatic access."
    )

    compliance: ClassVar[list[str]] = ["CIS AWS Foundations Benchmark 1.10"]

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:
        findings = []

        for resource in resources:
            if resource.get("resource_type") != "iam_user":
                continue

            user = resource["user_name"]
            password_enabled = resource.get("password_enabled")
            mfa_active = resource.get("mfa_active")

            if password_enabled is None or mfa_active is None:
                status = Status.ERROR
                description = (
                    f"Unable to determine console or MFA status for user {user}."
                )
            elif password_enabled and not mfa_active:
                status = Status.FAIL
                description = f"User {user} has a console password but no MFA."
            elif password_enabled:
                status = Status.PASS
                description = f"User {user} has MFA enabled."
            else:
                status = Status.PASS
                description = f"User {user} has no console password."

            findings.append(
                self.make_finding(
                    status=status,
                    region=region,
                    resource_id=user,
                    description=description,
                    remediation=(
                        "Verify IAM permissions and retry."
                        if status == Status.ERROR
                        else None
                    ),
                )
            )

        return findings
