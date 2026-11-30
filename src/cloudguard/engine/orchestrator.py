import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

from cloudguard.collectors.base import Collector
from cloudguard.models import CollectionResult, Finding, ScanResult
from cloudguard.rules.base import Rule
from cloudguard.utils.logging import get_logger

logger = get_logger("orchestrator")

DEFAULT_MAX_WORKERS = 8

# A collection task: (collector, region passed to the API, region label).
Task = tuple[Collector, str | None, str]


class ScanOrchestrator:
    """Coordinates AWS resource collection and security rule evaluation."""

    def __init__(
        self,
        session: Any,
        collectors: list[Collector],
        rules: list[Rule],
        max_workers: int = DEFAULT_MAX_WORKERS,
    ) -> None:
        if max_workers < 1:
            raise ValueError("max_workers must be at least 1")

        self.session = session
        self.collectors = collectors
        self.rules = rules
        self.max_workers = max_workers

    def get_account_id(self) -> str:
        """Identify the AWS account associated with this session."""
        sts = self.session.client("sts")
        identity = sts.get_caller_identity()
        return identity["Account"]

    # --------------------------------------------------
    # COLLECTION
    # --------------------------------------------------

    def _build_tasks(self, regions: list[str]) -> list[Task]:
        tasks: list[Task] = []
        for collector in self.collectors:
            if collector.is_global:
                tasks.append((collector, None, "global"))
            else:
                tasks.extend((collector, region, region) for region in regions)
        return tasks

    def _run_task(self, task: Task) -> CollectionResult | Exception:
        """Run one collector; return its exception instead of raising."""
        collector, region, label = task
        started = time.perf_counter()
        try:
            result = collector.collect(self.session, region)
        except Exception as error:
            logger.warning(
                "Collector %s failed in %s: %s", collector.service, label, error
            )
            return error
        logger.debug(
            "Collected %s in %s: %d resource(s) in %.2fs",
            collector.service,
            label,
            len(result.resources),
            time.perf_counter() - started,
        )
        return result

    # --------------------------------------------------
    # EVALUATION
    # --------------------------------------------------

    def _evaluate(
        self,
        collector: Collector,
        label: str,
        collection: CollectionResult,
        scan_result: ScanResult,
    ) -> None:
        for rule in self.rules:
            if rule.service != collector.service:
                continue

            started = time.perf_counter()
            try:
                findings = rule.evaluate(collection.resources, label)

                # Validate the rule's output.
                if not isinstance(findings, list):
                    raise TypeError(f"Rule {rule.rule_id} must return a list")

                if not all(isinstance(finding, Finding) for finding in findings):
                    raise TypeError(
                        f"Rule {rule.rule_id} returned an invalid finding object"
                    )

                scan_result.findings.extend(findings)

            except Exception as error:
                logger.warning("Rule %s failed: %s", rule.rule_id, error)
                scan_result.errors.append(
                    f"Rule {rule.rule_id} failed: {type(error).__name__}: {error}"
                )

            logger.debug(
                "Rule %s on %s took %.3fs",
                rule.rule_id,
                label,
                time.perf_counter() - started,
            )

    # --------------------------------------------------
    # PIPELINE
    # --------------------------------------------------

    def run_scan(
        self,
        regions: list[str] | None = None,
    ) -> ScanResult:
        """
        Collect AWS resources across regions (in parallel), evaluate the
        applicable rules, and aggregate the results.

        Results are processed in a fixed order, so output is deterministic
        regardless of which collector finishes first.
        """
        if regions is None:
            regions = ["us-east-1"]

        if not regions:
            raise ValueError("At least one AWS region must be specified")

        regions = list(dict.fromkeys(regions))

        scan_result = ScanResult(
            account_id=self.get_account_id(),
            started_at=datetime.now(UTC),
            regions=regions,
            rules_run=len(self.rules),
        )

        tasks = self._build_tasks(regions)
        logger.info(
            "Scanning account %s: %d collection task(s), %d rule(s), %d worker(s)",
            scan_result.account_id,
            len(tasks),
            len(self.rules),
            self.max_workers,
        )

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            outcomes = list(executor.map(self._run_task, tasks))

        for (collector, _, label), outcome in zip(tasks, outcomes, strict=True):
            if isinstance(outcome, Exception):
                scan_result.errors.append(
                    f"Collector {collector.service} failed "
                    f"in {label}: "
                    f"{type(outcome).__name__}: {outcome}"
                )
                continue

            for error in outcome.errors:
                scan_result.errors.append(
                    f"{error.service}: {error.resource_id}: "
                    f"{error.operation}: {error.message}"
                )

            self._evaluate(collector, label, outcome, scan_result)

        scan_result.finished_at = datetime.now(UTC)

        return scan_result
