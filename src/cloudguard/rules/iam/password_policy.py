from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class IAMPasswordPolicyRule(Rule):
    """Detect a missing or weak account password policy."""

    rule_id: ClassVar[str] = "CG-IAM-004"
    title: ClassVar[str] = "IAM password policy too weak"
    severity: ClassVar[Severity] = Severity.MEDIUM
    service: ClassVar[str] = "iam"

    description: ClassVar[str] = (
        "Checks that the account password policy requires at least 14 "
        "characters and prevents reuse of the last 24 passwords."
    )

    remediation: ClassVar[str] = (
        "Set an account password policy with a minimum length of 14 and "
        "password reuse prevention of 24."
    )

    compliance: ClassVar[list[str]] = [
        "CIS AWS Foundations Benchmark 1.8",
        "CIS AWS Foundations Benchmark 1.9",
    ]

    MIN_LENGTH: ClassVar[int] = 14
    MIN_REUSE_PREVENTION: ClassVar[int] = 24

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:
        findings = []

        for resource in resources:
            if resource.get("resource_type") != "password_policy":
                continue

            policy = resource.get("policy")
            problems = []

            if policy is None:
                problems.append("no account password policy is set")
            else:
                length = policy.get("MinimumPasswordLength", 0)
                reuse = policy.get("PasswordReusePrevention", 0)

                if length < self.MIN_LENGTH:
                    problems.append(
                        f"minimum length is {length} (required {self.MIN_LENGTH})"
                    )
                if reuse < self.MIN_REUSE_PREVENTION:
                    problems.append(
                        f"reuse prevention is {reuse} "
                        f"(required {self.MIN_REUSE_PREVENTION})"
                    )

            if problems:
                status = Status.FAIL
                description = (
                    "Password policy is too weak: " + "; ".join(problems) + "."
                )
            else:
                status = Status.PASS
                description = "Password policy meets length and reuse requirements."

            findings.append(
                self.make_finding(
                    status=status,
                    region=region,
                    resource_id="password_policy",
                    description=description,
                )
            )

        return findings
