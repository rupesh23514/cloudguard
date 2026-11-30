from abc import ABC, abstractmethod
from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status


class Rule(ABC):
    rule_id: ClassVar[str]
    title: ClassVar[str]
    severity: ClassVar[Severity]
    service: ClassVar[str]

    description: ClassVar[str]
    remediation: ClassVar[str]
    compliance: ClassVar[list[str]]

    @abstractmethod
    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:
        raise NotImplementedError

    def make_finding(
        self,
        *,
        status: Status,
        region: str,
        resource_id: str,
        description: str,
        remediation: str | None = None,
    ) -> Finding:
        """Build a Finding pre-filled with this rule's metadata."""
        if remediation is None:
            remediation = (
                "No action required."
                if status == Status.PASS
                else self.remediation
            )

        return Finding(
            rule_id=self.rule_id,
            title=self.title,
            severity=self.severity,
            status=status,
            service=self.service,
            region=region,
            resource_id=resource_id,
            description=description,
            remediation=remediation,
            compliance=list(self.compliance),
        )
