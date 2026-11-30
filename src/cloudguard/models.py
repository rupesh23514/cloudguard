from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Status(str, Enum):
    # A status value, not a password (silences Bandit and ruff S105).
    PASS = "pass"  # noqa: S105  # nosec B105
    FAIL = "fail"
    ERROR = "error"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    status: Status
    service: str
    region: str
    resource_id: str
    description: str
    remediation: str
    compliance: list[str] = field(default_factory=list)


@dataclass
class CollectionError:
    service: str
    resource_id: str
    operation: str
    message: str


@dataclass
class CollectionResult:
    resources: list[dict] = field(default_factory=list)
    errors: list[CollectionError] = field(default_factory=list)


@dataclass
class ScanResult:
    account_id: str
    started_at: datetime
    finished_at: datetime | None = None
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)
    rules_run: int = 0

    @property
    def duration_seconds(self) -> float | None:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def error_findings(self) -> int:
        return sum(finding.status == Status.ERROR for finding in self.findings)

    def severity_counts(self) -> dict[str, int]:
        """Failed findings per severity, in severity order."""
        counts = {severity.value: 0 for severity in Severity}
        for finding in self.findings:
            if finding.status == Status.FAIL:
                counts[finding.severity.value] += 1
        return counts

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def failed_findings(self) -> int:
        return sum(finding.status == Status.FAIL for finding in self.findings)

    @property
    def passed_findings(self) -> int:
        return sum(finding.status == Status.PASS for finding in self.findings)
