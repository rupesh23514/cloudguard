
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
    PASS = "pass"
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

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def failed_findings(self) -> int:
        return sum(
            finding.status == Status.FAIL
            for finding in self.findings
        )

    @property
    def passed_findings(self) -> int:
        return sum(
            finding.status == Status.PASS
            for finding in self.findings
        )
