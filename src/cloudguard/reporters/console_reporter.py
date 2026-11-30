
from cloudguard.models import ScanResult


def render_console(result: ScanResult) -> str:
    """Generate a human-readable scan report."""

    lines = [
        "=" * 65,
        "                 CLOUDGUARD SECURITY REPORT",
        "=" * 65,
        f"Account ID:         {result.account_id}",
        f"Total findings:     {result.total_findings}",
        f"Passed checks:      {result.passed_findings}",
        f"Failed checks:      {result.failed_findings}",
        f"Collection errors:  {len(result.errors)}",
        "-" * 65,
        "FINDINGS",
        "-" * 65,
    ]

    if not result.findings:
        lines.append("No findings detected.")
    else:
        for finding in result.findings:
            lines.extend([
                f"[{finding.severity.value.upper()}] {finding.rule_id}",
                f"Title:       {finding.title}",
                f"Status:      {finding.status.value.upper()}",
                f"Service:     {finding.service}",
                f"Region:      {finding.region}",
                f"Resource:    {finding.resource_id}",
                f"Description: {finding.description}",
                f"Remediation: {finding.remediation}",
                "-" * 65,
            ])

    if result.errors:
        lines.append("COLLECTION / SCAN ERRORS")
        for error in result.errors:
            lines.append(f"ERROR: {error}")

    lines.extend([
        "=" * 65,
        "Scan completed.",
        "=" * 65,
    ])

    return "\n".join(lines)
