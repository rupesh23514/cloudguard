from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class RDSPublicAccessRule(Rule):
    """Detect RDS DB instances that are publicly accessible."""

    rule_id: ClassVar[str] = "CG-RDS-001"
    title: ClassVar[str] = "RDS instance publicly accessible"
    severity: ClassVar[Severity] = Severity.CRITICAL
    service: ClassVar[str] = "rds"

    description: ClassVar[str] = (
        "Checks whether RDS DB instances are configured to be reachable "
        "from the public internet."
    )

    remediation: ClassVar[str] = (
        "Modify the DB instance and turn off public accessibility. Reach it "
        "through a VPN, bastion host, or private application tier."
    )

    compliance: ClassVar[list[str]] = ["CIS AWS Foundations Benchmark 2.3.3"]

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:
        findings = []

        for resource in resources:
            if resource.get("resource_type") != "db_instance":
                continue

            db_id = resource["db_instance_id"]
            public = resource.get("publicly_accessible")
            remediation = None

            if not isinstance(public, bool):
                status = Status.ERROR
                description = (
                    f"Unable to determine public accessibility for DB "
                    f"instance {db_id}."
                )
                remediation = "Verify RDS permissions and retry."
            elif public:
                status = Status.FAIL
                description = f"DB instance {db_id} is publicly accessible."
            else:
                status = Status.PASS
                description = f"DB instance {db_id} is not publicly accessible."

            findings.append(
                self.make_finding(
                    status=status,
                    region=region,
                    resource_id=db_id,
                    description=description,
                    remediation=remediation,
                )
            )

        return findings
