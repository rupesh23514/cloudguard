"""
Terminal report: a Rich table of failed and errored checks, sorted by
severity, followed by one remediation line per rule. Passed checks are
counted but not listed (the JSON and HTML reports list everything).
"""

from io import StringIO

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from cloudguard.models import Finding, ScanResult, Severity, Status

WIDTH = 65

SEVERITY_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

STATUS_STYLES = {
    Status.FAIL: "bold red",
    Status.ERROR: "magenta",
    Status.PASS: "green",
}

SEVERITY_RANK = {severity: rank for rank, severity in enumerate(Severity)}
STATUS_RANK = {Status.FAIL: 0, Status.ERROR: 1, Status.PASS: 2}


def _sort_key(finding: Finding) -> tuple:
    return (
        STATUS_RANK[finding.status],
        SEVERITY_RANK[finding.severity],
        finding.rule_id,
        finding.region,
        finding.resource_id,
    )


def _findings_table(findings: list[Finding], ascii_only: bool) -> Table:
    table = Table(
        show_lines=False,
        header_style="bold",
        expand=True,
        box=box.ASCII if ascii_only else box.HEAVY_HEAD,
    )
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Region", no_wrap=True)
    table.add_column("Resource", overflow="fold")
    table.add_column("Description", overflow="fold", ratio=2)

    for finding in findings:
        table.add_row(
            Text(
                finding.severity.value.upper(), style=SEVERITY_STYLES[finding.severity]
            ),
            finding.rule_id,
            Text(finding.status.value.upper(), style=STATUS_STYLES[finding.status]),
            finding.region,
            finding.resource_id,
            finding.description,
        )

    return table


def render_console(
    result: ScanResult,
    color: bool = False,
    ascii_only: bool = False,
) -> str:
    """
    Generate a human-readable scan report.

    color adds ANSI styles; ascii_only draws the table with plain ASCII for
    terminals that cannot print box-drawing characters (e.g. cp1252).
    """

    buffer = StringIO()
    console = Console(
        file=buffer,
        width=120,
        force_terminal=color,
        no_color=not color,
        highlight=False,
        soft_wrap=False,
    )

    console.print("=" * WIDTH)
    console.print("                 CLOUDGUARD SECURITY REPORT", style="bold")
    console.print("=" * WIDTH)
    console.print(f"Account ID:         {result.account_id}")
    if result.regions:
        console.print(f"Regions:            {', '.join(result.regions)}")
    console.print(f"Total findings:     {result.total_findings}")
    console.print(f"Passed checks:      {result.passed_findings}")
    console.print(f"Failed checks:      {result.failed_findings}")
    console.print(f"Errored checks:     {result.error_findings}")
    console.print(f"Collection errors:  {len(result.errors)}")

    counts = result.severity_counts()
    if any(counts.values()):
        parts = Text("Failed by severity: ")
        for severity in Severity:
            if counts[severity.value]:
                parts.append(
                    f"{severity.value.upper()} {counts[severity.value]}  ",
                    style=SEVERITY_STYLES[severity],
                )
        console.print(parts)

    console.print("-" * WIDTH)
    console.print("FINDINGS", style="bold")
    console.print("-" * WIDTH)

    problems = sorted(
        (f for f in result.findings if f.status != Status.PASS),
        key=_sort_key,
    )

    if not result.findings:
        console.print("No findings detected.")
    elif not problems:
        console.print(f"All {result.passed_findings} checks passed.", style="green")
    else:
        console.print(_findings_table(problems, ascii_only))

        if result.passed_findings:
            console.print(
                f"{result.passed_findings} passed check(s) not shown; "
                "use --output json or html for the full list.",
                style="dim",
            )

        console.print("-" * WIDTH)
        console.print("REMEDIATION", style="bold")
        console.print("-" * WIDTH)

        seen: set[str] = set()
        for finding in problems:
            if finding.status != Status.FAIL or finding.rule_id in seen:
                continue
            seen.add(finding.rule_id)
            compliance = (
                f" [{', '.join(finding.compliance)}]" if finding.compliance else ""
            )
            console.print(
                Text.assemble(
                    (finding.rule_id, "bold"),
                    f"{compliance}: {finding.remediation}",
                )
            )

    if result.errors:
        console.print("-" * WIDTH)
        console.print("COLLECTION / SCAN ERRORS", style="bold magenta")
        for error in result.errors:
            console.print(f"ERROR: {error}", markup=False)

    console.print("=" * WIDTH)
    console.print("Scan completed.")
    console.print("=" * WIDTH)

    return buffer.getvalue().rstrip("\n")
