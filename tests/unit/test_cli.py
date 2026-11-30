import pytest
from typer.testing import CliRunner

from cloudguard import cli

runner = CliRunner()


def test_scan_html_output(monkeypatch):
    from datetime import UTC, datetime

    from cloudguard.models import ScanResult

    class FakeOrchestrator:
        def __init__(self, session, collectors, rules, **kwargs):
            pass

        def run_scan(self, regions=None):
            return ScanResult(
                account_id="123456789012",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC),
            )

    monkeypatch.setattr(cli.boto3, "Session", lambda **kwargs: object())
    monkeypatch.setattr(cli, "ScanOrchestrator", FakeOrchestrator)

    result = runner.invoke(cli.app, ["scan", "--output", "html"])

    assert result.exit_code == 0, result.output
    assert "<!DOCTYPE html>" in result.output
    assert "CloudGuard Security Report" in result.output


def test_scan_html_output_file(monkeypatch, tmp_path):
    from datetime import UTC, datetime

    from cloudguard.models import ScanResult

    output_file = tmp_path / "report.html"

    class FakeOrchestrator:
        def __init__(self, session, collectors, rules, **kwargs):
            pass

        def run_scan(self, regions=None):
            return ScanResult(
                account_id="123456789012",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC),
            )

    monkeypatch.setattr(cli.boto3, "Session", lambda **kwargs: object())
    monkeypatch.setattr(cli, "ScanOrchestrator", FakeOrchestrator)

    result = runner.invoke(
        cli.app,
        [
            "scan",
            "--output",
            "html",
            "--output-file",
            str(output_file),
        ],
    )

    assert result.exit_code == 0, result.output
    assert output_file.exists()

    report = output_file.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in report
    assert "CloudGuard Security Report" in report


def test_scan_json_output(monkeypatch):

    def fake_session(profile_name=None):
        return object()

    class FakeOrchestrator:
        def __init__(self, session, collectors, rules, **kwargs):
            pass

        def run_scan(self, regions=None):
            from datetime import UTC, datetime

            from cloudguard.models import ScanResult

            return ScanResult(
                account_id="123456789012",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC),
            )

    monkeypatch.setattr(cli.boto3, "Session", fake_session)
    monkeypatch.setattr(cli, "ScanOrchestrator", FakeOrchestrator)

    result = runner.invoke(cli.app, ["scan", "--output", "json"])

    assert result.exit_code == 0, result.output
    assert '"account_id": "123456789012"' in result.output
    assert '"total_findings": 0' in result.output


def test_scan_json_output_file(monkeypatch, tmp_path):
    import json
    from datetime import UTC, datetime

    from cloudguard.models import ScanResult

    output_file = tmp_path / "report.json"

    class FakeOrchestrator:
        def __init__(self, session, collectors, rules, **kwargs):
            pass

        def run_scan(self, regions=None):
            return ScanResult(
                account_id="123456789012",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC),
            )

    monkeypatch.setattr(cli.boto3, "Session", lambda **kwargs: object())
    monkeypatch.setattr(cli, "ScanOrchestrator", FakeOrchestrator)

    result = runner.invoke(
        cli.app,
        ["scan", "--output", "json", "--output-file", str(output_file)],
    )

    assert result.exit_code == 0, result.output
    assert output_file.exists()

    report = json.loads(output_file.read_text(encoding="utf-8"))
    assert report["account_id"] == "123456789012"


def test_root_help():
    result = runner.invoke(cli.app, ["--help"])

    assert result.exit_code == 0
    assert "scan" in result.output
    assert "rules" in result.output


def test_version():
    result = runner.invoke(cli.app, ["version"])

    assert result.exit_code == 0
    assert cli.__version__ in result.output


def test_list_rules():
    result = runner.invoke(cli.app, ["rules", "list"])

    assert result.exit_code == 0
    assert "CG-S3-002" in result.output


def test_show_rule():
    result = runner.invoke(cli.app, ["rules", "show", "CG-S3-002"])

    assert result.exit_code == 0
    assert "S3 bucket encryption disabled" in result.output


def test_show_unknown_rule():
    result = runner.invoke(cli.app, ["rules", "show", "CG-UNKNOWN-999"])

    assert result.exit_code == 1
    assert "not found" in result.output.lower()


def test_scan_parses_profile_and_multiple_regions(monkeypatch):
    captured = {}

    # Prevent the test from creating a real AWS session.
    def fake_session(profile_name=None):
        captured["profile"] = profile_name
        return object()

    # Return a simple fake scan result.
    class FakeOrchestrator:
        def __init__(self, session, collectors, rules, **kwargs):
            captured["session"] = session
            captured["collectors"] = collectors
            captured["rules"] = rules

        def run_scan(self, regions=None):
            captured["regions"] = regions

            from datetime import UTC, datetime

            from cloudguard.models import ScanResult

            return ScanResult(
                account_id="123456789012",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC),
            )

    monkeypatch.setattr(cli.boto3, "Session", fake_session)
    monkeypatch.setattr(cli, "ScanOrchestrator", FakeOrchestrator)

    result = runner.invoke(
        cli.app,
        [
            "scan",
            "--profile",
            "dev",
            "--region",
            "us-east-1",
            "--region",
            "ap-south-1",
        ],
    )

    assert result.exit_code == 0, result.output
    assert captured["profile"] == "dev"
    assert captured["regions"] == ["us-east-1", "ap-south-1"]


def run_scan_with_findings(monkeypatch, findings, args=None, errors=None):
    """Run the CLI with simulated findings and no real AWS connection."""
    from datetime import UTC, datetime

    from cloudguard.models import ScanResult

    class FakeOrchestrator:
        def __init__(self, session, collectors, rules, **kwargs):
            pass

        def run_scan(self, regions=None):
            return ScanResult(
                account_id="123456789012",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC),
                findings=findings,
                errors=errors or [],
            )

    monkeypatch.setattr(
        cli.boto3,
        "Session",
        lambda **kwargs: object(),
    )
    monkeypatch.setattr(
        cli,
        "ScanOrchestrator",
        FakeOrchestrator,
    )

    return runner.invoke(
        cli.app,
        ["scan"] + (args or []),
    )


def create_finding(severity, status):
    """Create a simulated security finding."""
    from cloudguard.models import Finding, Severity, Status

    return Finding(
        rule_id="CG-TEST-001",
        title="Test security finding",
        severity=Severity(severity),
        status=Status(status),
        service="s3",
        region="us-east-1",
        resource_id="test-bucket",
        description="Simulated security finding for testing.",
        remediation="Fix the simulated security issue.",
        compliance=[],
    )


@pytest.mark.parametrize(
    ("finding_severity", "fail_on", "expected_exit_code"),
    [
        ("critical", "critical", 1),
        ("high", "high", 1),
        ("medium", "high", 0),
        ("low", "medium", 0),
        ("medium", "medium", 1),
        ("low", "low", 1),
    ],
)
def test_fail_on_severity_threshold(
    monkeypatch,
    finding_severity,
    fail_on,
    expected_exit_code,
):
    finding = create_finding(finding_severity, "fail")

    result = run_scan_with_findings(
        monkeypatch,
        [finding],
        ["--fail-on", fail_on],
    )

    assert result.exit_code == expected_exit_code, result.output


def test_fail_on_ignores_passed_findings(monkeypatch):
    finding = create_finding("critical", "pass")

    result = run_scan_with_findings(
        monkeypatch,
        [finding],
        ["--fail-on", "critical"],
    )

    assert result.exit_code == 0, result.output
    assert "Security gate PASSED" in result.output


def test_severity_filter_does_not_bypass_fail_on(monkeypatch):
    finding = create_finding("high", "fail")

    result = run_scan_with_findings(
        monkeypatch,
        [finding],
        [
            "--severity",
            "critical",
            "--fail-on",
            "high",
        ],
    )

    assert result.exit_code == 1, result.output
    assert "Security gate FAILED" in result.output


def test_scan_incomplete_returns_exit_code_3(monkeypatch):
    result = run_scan_with_findings(
        monkeypatch,
        [],
        errors=["s3: test-bucket: get_bucket_encryption: Access denied"],
    )

    assert result.exit_code == 3, result.output
    assert "SCAN INCOMPLETE" in result.output
    assert "Access denied" in result.output
