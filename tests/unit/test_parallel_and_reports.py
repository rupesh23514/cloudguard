import json
import threading
import time
from datetime import UTC, datetime
from typing import ClassVar
from unittest.mock import Mock

import pytest
from typer.testing import CliRunner

from cloudguard import cli
from cloudguard.collectors.base import Collector
from cloudguard.engine.orchestrator import ScanOrchestrator
from cloudguard.models import CollectionResult, Finding, ScanResult, Severity, Status
from cloudguard.reporters.html_reporter import render_html
from cloudguard.reporters.json_reporter import SCHEMA_VERSION, render_json
from cloudguard.rules.base import Rule

runner = CliRunner()


def make_finding(
    rule_id="CG-TEST-001", severity=Severity.HIGH, status=Status.FAIL, resource="r1"
):
    return Finding(
        rule_id=rule_id,
        title="Test",
        severity=severity,
        status=status,
        service="test",
        region="us-east-1",
        resource_id=resource,
        description="d",
        remediation="r",
    )


def mock_session():
    session = Mock()
    session.client.return_value.get_caller_identity.return_value = {
        "Account": "123456789012"
    }
    return session


# --------------------------------------------------
# Parallel orchestrator
# --------------------------------------------------


class SlowCollector(Collector):
    """Collector whose delay is inversely related to region order."""

    service = "test"
    is_global = False

    def __init__(self, delays):
        self.delays = delays
        self.threads = set()

    def collect(self, session, region=None):
        self.threads.add(threading.get_ident())
        time.sleep(self.delays[region])
        return CollectionResult(resources=[{"region": region}])


class EchoRule(Rule):
    rule_id = "CG-TEST-001"
    title = "Echo"
    severity = Severity.LOW
    service = "test"
    description = ""
    remediation = ""
    compliance: ClassVar[list[str]] = []

    def evaluate(self, resources, region):
        return [
            make_finding(resource=resource["region"], status=Status.PASS)
            for resource in resources
        ]


def test_parallel_collection_keeps_region_order():
    regions = ["r1", "r2", "r3", "r4"]
    # The first region is slowest, so it finishes last.
    collector = SlowCollector({"r1": 0.3, "r2": 0.2, "r3": 0.1, "r4": 0.0})

    result = ScanOrchestrator(
        mock_session(), [collector], [EchoRule()], max_workers=4
    ).run_scan(regions)

    assert [finding.resource_id for finding in result.findings] == regions
    assert len(collector.threads) > 1
    assert result.regions == regions
    assert result.rules_run == 1
    assert result.duration_seconds is not None


def test_orchestrator_rejects_zero_workers():
    with pytest.raises(ValueError, match="max_workers"):
        ScanOrchestrator(Mock(), [], [], max_workers=0)


def test_severity_counts_only_count_failures():
    result = ScanResult(
        account_id="1",
        started_at=datetime.now(UTC),
        findings=[
            make_finding(severity=Severity.CRITICAL),
            make_finding(severity=Severity.CRITICAL, status=Status.PASS),
            make_finding(severity=Severity.LOW),
            make_finding(status=Status.ERROR),
        ],
    )

    assert result.severity_counts() == {
        "critical": 1,
        "high": 0,
        "medium": 0,
        "low": 1,
        "info": 0,
    }
    assert result.error_findings == 1


# --------------------------------------------------
# Reports
# --------------------------------------------------


def sample_result():
    return ScanResult(
        account_id="123456789012",
        started_at=datetime.now(UTC),
        finished_at=datetime.now(UTC),
        findings=[make_finding(severity=Severity.CRITICAL)],
        regions=["us-east-1"],
        rules_run=1,
    )


def test_json_report_is_versioned():
    report = json.loads(render_json(sample_result()))

    assert report["schema_version"] == SCHEMA_VERSION
    assert report["tool"]["name"] == "cloudguard"
    assert report["regions"] == ["us-east-1"]
    assert report["summary"]["failed_by_severity"]["critical"] == 1


def test_html_report_has_filters_and_chart():
    report = render_html(sample_result())

    assert 'data-filter="severity"' in report
    assert 'data-severity="critical"' in report
    assert "Failed Checks by Severity" in report
    assert "Content-Security-Policy" in report


# --------------------------------------------------
# CLI: fail-soft, output config, flags
# --------------------------------------------------


def run_cli(monkeypatch, result, args, tmp_path):
    class FakeOrchestrator:
        def __init__(self, session, collectors, rules, **kwargs):
            pass

        def run_scan(self, regions=None):
            return result

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli.boto3, "Session", lambda **kwargs: object())
    monkeypatch.setattr(cli, "ScanOrchestrator", FakeOrchestrator)
    return runner.invoke(cli.app, ["scan", *args])


def test_incomplete_scan_still_prints_report(monkeypatch, tmp_path):
    result = sample_result()
    result.findings = [make_finding(severity=Severity.LOW)]
    result.errors = ["iam: credential_report: AccessDenied"]

    outcome = run_cli(monkeypatch, result, [], tmp_path)

    assert outcome.exit_code == 3
    assert "CLOUDGUARD SECURITY REPORT" in outcome.output
    assert "SCAN INCOMPLETE" in outcome.output


def test_blocking_findings_win_over_incomplete(monkeypatch, tmp_path):
    result = sample_result()
    result.errors = ["iam: credential_report: AccessDenied"]

    outcome = run_cli(monkeypatch, result, [], tmp_path)

    assert outcome.exit_code == 1
    assert "Security gate FAILED" in outcome.output
    assert "SCAN INCOMPLETE" in outcome.output


def test_config_output_formats_write_to_directory(monkeypatch, tmp_path):
    (tmp_path / "cloudguard.yaml").write_text(
        "fail_on: critical\n"
        "output:\n  formats: [console, json, html]\n  directory: out\n",
        encoding="utf-8",
    )
    result = sample_result()
    result.findings = [make_finding(severity=Severity.LOW)]

    outcome = run_cli(monkeypatch, result, [], tmp_path)

    assert outcome.exit_code == 0, outcome.output
    assert "CLOUDGUARD SECURITY REPORT" in outcome.output
    report = json.loads((tmp_path / "out" / "cloudguard-report.json").read_text())
    assert report["findings"][0]["severity"] == "low"
    assert (tmp_path / "out" / "cloudguard-report.html").is_file()


def test_cli_output_flag_overrides_config_formats(monkeypatch, tmp_path):
    (tmp_path / "cloudguard.yaml").write_text(
        "output:\n  formats: [html]\n  directory: out\n", encoding="utf-8"
    )
    result = sample_result()
    result.findings = []

    outcome = run_cli(monkeypatch, result, ["--output", "json"], tmp_path)

    assert outcome.exit_code == 0, outcome.output
    assert '"schema_version"' in outcome.output
    assert not (tmp_path / "out").exists()


def test_summary_line_is_printed(monkeypatch, tmp_path):
    result = sample_result()
    result.findings = []

    outcome = run_cli(monkeypatch, result, [], tmp_path)

    assert "Scanned us-east-1 with 1 rule(s)" in outcome.output


def test_quiet_hides_summary(monkeypatch, tmp_path):
    result = sample_result()
    result.findings = []

    outcome = run_cli(monkeypatch, result, ["--quiet"], tmp_path)

    assert outcome.exit_code == 0
    assert "Scanned" not in outcome.output
    assert "Starting CloudGuard scan" not in outcome.output


def test_verbose_and_quiet_conflict(monkeypatch, tmp_path):
    outcome = run_cli(monkeypatch, sample_result(), ["-v", "-q"], tmp_path)

    assert outcome.exit_code == 2


def test_no_credentials_gives_friendly_message(monkeypatch, tmp_path):
    from botocore.exceptions import NoCredentialsError

    class FailingOrchestrator:
        def __init__(self, *args, **kwargs):
            pass

        def run_scan(self, regions=None):
            raise NoCredentialsError()

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli.boto3, "Session", lambda **kwargs: object())
    monkeypatch.setattr(cli, "ScanOrchestrator", FailingOrchestrator)

    outcome = runner.invoke(cli.app, ["scan"])

    assert outcome.exit_code == 3
    assert "No AWS credentials found" in outcome.output
