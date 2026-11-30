
from datetime import UTC, datetime
from typing import Any

from cloudguard.collectors.base import Collector
from cloudguard.models import Finding, ScanResult
from cloudguard.rules.base import Rule


class ScanOrchestrator:
    """Coordinates AWS resource collection and security rule evaluation."""

    def __init__(
        self,
        session: Any,
        collectors: list[Collector],
        rules: list[Rule],
    ) -> None:
        self.session = session
        self.collectors = collectors
        self.rules = rules

    def get_account_id(self) -> str:
        """Identify the AWS account associated with this session."""
        sts = self.session.client("sts")
        identity = sts.get_caller_identity()
        return identity["Account"]

    def run_scan(
        self,
        regions: list[str] | None = None,
    ) -> ScanResult:
        """
        Collect AWS resources across multiple regions,
        evaluate applicable security rules, and aggregate results.
        """
        if regions is None:
            regions = ["us-east-1"]

        if not regions:
            raise ValueError("At least one AWS region must be specified")

        regions = list(dict.fromkeys(regions))

        started_at = datetime.now(UTC)

        scan_result = ScanResult(
            account_id=self.get_account_id(),
            started_at=started_at,
        )

        for collector in self.collectors:
            collector_regions = (
                [None] if collector.is_global else regions
            )

            for collector_region in collector_regions:
                finding_region = (
                    "global" if collector.is_global else collector_region
                )

                try:
                    collection = collector.collect(
                        self.session,
                        collector_region,
                    )

                    for error in collection.errors:
                        scan_result.errors.append(
                            f"{error.service}: {error.resource_id}: "
                            f"{error.operation}: {error.message}"
                        )

                    matching_rules = [
                        rule
                        for rule in self.rules
                        if rule.service == collector.service
                    ]

                    for rule in matching_rules:
                        try:
                            findings = rule.evaluate(
                                collection.resources,
                                finding_region,
                            )

                            # Validate the rule's output.
                            if not isinstance(findings, list):
                                raise TypeError(
                                    f"Rule {rule.rule_id} must return a list"
                                )

                            if not all(
                                isinstance(finding, Finding)
                                for finding in findings
                            ):
                                raise TypeError(
                                    f"Rule {rule.rule_id} returned "
                                    "an invalid finding object"
                                )

                            scan_result.findings.extend(findings)

                        except Exception as error:  # noqa: BLE001
                            scan_result.errors.append(
                                f"Rule {rule.rule_id} failed: "
                                f"{type(error).__name__}: {error}"
                            )

                except Exception as error:  # noqa: BLE001
                    scan_result.errors.append(
                        f"Collector {collector.service} failed "
                        f"in {finding_region}: "
                        f"{type(error).__name__}: {error}"
                    )

        scan_result.finished_at = datetime.now(UTC)

        return scan_result
