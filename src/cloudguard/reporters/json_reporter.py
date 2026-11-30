
import json
from datetime import datetime

from cloudguard.models import ScanResult


def _format_datetime(value: datetime | None) -> str | None:
    """Convert a datetime to an ISO 8601 string."""
    if value is None:
        return None

    return value.isoformat()


def render_json(result: ScanResult) -> str:
    """Convert a CloudGuard scan result into formatted JSON."""

    report = {
        "account_id": result.account_id,
        "started_at": _format_datetime(result.started_at),
        "finished_at": _format_datetime(result.finished_at),
        "summary": {
            "total_findings": result.total_findings,
            "passed_checks": result.passed_findings,
            "failed_checks": result.failed_findings,
            "collection_errors": len(result.errors),
        },
        "findings": [
            {
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity.value,
                "status": finding.status.value,
                "service": finding.service,
                "region": finding.region,
                "resource_id": finding.resource_id,
                "description": finding.description,
                "remediation": finding.remediation,
                "compliance": finding.compliance,
            }
            for finding in result.findings
        ],
        "errors": result.errors,
    }

    return json.dumps(report, indent=4)
