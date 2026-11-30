"""
Self-contained HTML report: one file, no external assets, with a severity
chart and client-side filters. Every value from AWS is HTML-escaped.
"""

from html import escape

from cloudguard import __version__
from cloudguard.models import ScanResult, Severity, Status

SEVERITY_COLORS = {
    Severity.CRITICAL: "#b42318",
    Severity.HIGH: "#d9480f",
    Severity.MEDIUM: "#b08800",
    Severity.LOW: "#2563eb",
    Severity.INFO: "#6b7280",
}

STATUS_COLORS = {
    Status.FAIL: "#b42318",
    Status.PASS: "#1a7f37",
    Status.ERROR: "#8250df",
}

FILTER_SCRIPT = """
<script>
(function () {
  var selects = document.querySelectorAll("select[data-filter]");
  var rows = document.querySelectorAll("tbody.finding");
  var empty = document.getElementById("no-match");
  function apply() {
    var shown = 0;
    rows.forEach(function (row) {
      var visible = true;
      selects.forEach(function (select) {
        var key = select.getAttribute("data-filter");
        if (select.value && row.getAttribute("data-" + key) !== select.value) {
          visible = false;
        }
      });
      row.hidden = !visible;
      if (visible) { shown += 1; }
    });
    if (empty) { empty.hidden = shown !== 0 || rows.length === 0; }
  }
  selects.forEach(function (select) { select.addEventListener("change", apply); });
  apply();
})();
</script>
"""


def _options(values: list[str]) -> str:
    return "".join(
        f'<option value="{escape(value)}">{escape(value.upper())}</option>'
        for value in values
    )


def _severity_chart(result: ScanResult) -> str:
    counts = result.severity_counts()
    peak = max(counts.values()) or 1
    bars = []

    for severity in Severity:
        count = counts[severity.value]
        width = round(count / peak * 100)
        bars.append(
            f"""
            <div class="bar-row">
                <span class="bar-label">{severity.value.upper()}</span>
                <span class="bar-track">
                    <span class="bar" style="width:{width}%;background:{SEVERITY_COLORS[severity]}"></span>
                </span>
                <span class="bar-count">{count}</span>
            </div>"""
        )

    return "".join(bars)


def render_html(result: ScanResult) -> str:
    """Generate a standalone HTML security report."""

    findings_html = ""

    if not result.findings:
        findings_html = """
        <tbody>
            <tr>
                <td colspan="7">No findings detected.</td>
            </tr>
        </tbody>
        """
    else:
        for finding in result.findings:
            severity_color = SEVERITY_COLORS[finding.severity]
            status_color = STATUS_COLORS[finding.status]
            findings_html += f"""
            <tbody class="finding"
                   data-severity="{escape(finding.severity.value)}"
                   data-status="{escape(finding.status.value)}"
                   data-service="{escape(finding.service)}">
            <tr>
                <td>{escape(finding.rule_id)}</td>
                <td>{escape(finding.title)}</td>
                <td><span class="pill" style="background:{severity_color}">{escape(finding.severity.value.upper())}</span></td>
                <td><span class="pill" style="background:{status_color}">{escape(finding.status.value.upper())}</span></td>
                <td>{escape(finding.service)}</td>
                <td>{escape(finding.region)}</td>
                <td>{escape(finding.resource_id)}</td>
            </tr>
            <tr class="detail">
                <td colspan="7">
                    <strong>Description:</strong>
                    {escape(finding.description)}
                    <br>
                    <strong>Remediation:</strong>
                    {escape(finding.remediation)}
                    <br>
                    <strong>Compliance:</strong>
                    {escape(", ".join(finding.compliance) or "Not mapped")}
                </td>
            </tr>
            </tbody>
            """

    errors_html = ""

    if result.errors:
        errors_html = "<h2>Collection / Scan Errors</h2><ul>"

        for error in result.errors:
            errors_html += f"<li>{escape(error)}</li>"

        errors_html += "</ul>"
    else:
        errors_html = "<p>No collection errors.</p>"

    services = sorted({finding.service for finding in result.findings})
    finished = (
        escape(result.finished_at.isoformat())
        if result.finished_at
        else "Not completed"
    )
    regions = escape(", ".join(result.regions) or "n/a")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy"
          content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
    <title>CloudGuard Security Report</title>
    <style>
        :root {{
            --bg: #f4f6f9; --fg: #222; --card: #fff; --line: #ddd;
            --head: #17365d; --stripe: #f1f4f8;
        }}
        @media (prefers-color-scheme: dark) {{
            :root {{
                --bg: #11161d; --fg: #e6e6e6; --card: #1b222c; --line: #2f3a48;
                --head: #24456f; --stripe: #161c24;
            }}
        }}
        body {{
            font-family: system-ui, Arial, sans-serif;
            margin: 30px;
            background: var(--bg);
            color: var(--fg);
        }}
        h1, h2 {{ color: inherit; }}
        .summary {{
            display: flex;
            flex-wrap: wrap;
            gap: 15px;
            margin: 20px 0;
        }}
        .card {{
            background: var(--card);
            padding: 18px;
            border-radius: 8px;
            min-width: 130px;
            box-shadow: 0 2px 5px #00000015;
        }}
        .card strong {{
            display: block;
            font-size: 24px;
            margin-top: 8px;
        }}
        .chart {{ background: var(--card); padding: 18px; border-radius: 8px; max-width: 520px; }}
        .bar-row {{ display: flex; align-items: center; gap: 10px; margin: 6px 0; }}
        .bar-label {{ width: 80px; font-size: 13px; }}
        .bar-track {{ flex: 1; background: var(--stripe); height: 14px; border-radius: 7px; overflow: hidden; }}
        .bar {{ display: block; height: 100%; }}
        .bar-count {{ width: 30px; text-align: right; font-variant-numeric: tabular-nums; }}
        .filters {{ display: flex; flex-wrap: wrap; gap: 12px; margin: 16px 0; }}
        .filters label {{ font-size: 14px; }}
        .pill {{ color: #fff; padding: 2px 8px; border-radius: 10px; font-size: 12px; white-space: nowrap; }}
        table {{
            width: 100%;
            border-collapse: collapse;
            background: var(--card);
        }}
        th, td {{
            padding: 12px;
            border: 1px solid var(--line);
            text-align: left;
            overflow-wrap: anywhere;
        }}
        th {{
            background: var(--head);
            color: white;
        }}
        tr.detail td {{ background: var(--stripe); font-size: 14px; }}
        ul {{
            background: var(--card);
            padding: 20px 40px;
        }}
        footer {{ margin-top: 30px; font-size: 13px; opacity: 0.8; }}
    </style>
</head>
<body>
    <h1>CloudGuard Security Report</h1>

    <p><strong>Account ID:</strong> {escape(result.account_id)}</p>
    <p><strong>Regions:</strong> {regions}</p>
    <p><strong>Started:</strong> {escape(result.started_at.isoformat())}</p>
    <p><strong>Finished:</strong> {finished}</p>

    <div class="summary">
        <div class="card">
            Total Findings
            <strong>{result.total_findings}</strong>
        </div>
        <div class="card">
            Passed Checks
            <strong>{result.passed_findings}</strong>
        </div>
        <div class="card">
            Failed Checks
            <strong>{result.failed_findings}</strong>
        </div>
        <div class="card">
            Errored Checks
            <strong>{result.error_findings}</strong>
        </div>
        <div class="card">
            Collection Errors
            <strong>{len(result.errors)}</strong>
        </div>
    </div>

    <h2>Failed Checks by Severity</h2>
    <div class="chart">{_severity_chart(result)}</div>

    <h2>Security Findings</h2>

    <div class="filters">
        <label>Severity
            <select data-filter="severity">
                <option value="">All</option>{_options([s.value for s in Severity])}
            </select>
        </label>
        <label>Status
            <select data-filter="status">
                <option value="">All</option>{_options([s.value for s in Status])}
            </select>
        </label>
        <label>Service
            <select data-filter="service">
                <option value="">All</option>{_options(services)}
            </select>
        </label>
    </div>

    <table>
        <thead>
            <tr>
                <th>Rule ID</th>
                <th>Title</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Service</th>
                <th>Region</th>
                <th>Resource</th>
            </tr>
        </thead>
        {findings_html}
    </table>
    <p id="no-match" hidden>No findings match the selected filters.</p>

    {errors_html}

    <footer>
        <p>Generated by CloudGuard {escape(__version__)} — Read-only AWS Security Scanner</p>
    </footer>
    {FILTER_SCRIPT}
</body>
</html>
"""
