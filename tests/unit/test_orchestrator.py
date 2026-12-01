from collections import Counter

import boto3
import pytest
from moto import mock_aws

from cloudguard.collectors.s3 import S3Collector
from cloudguard.engine.orchestrator import ScanOrchestrator
from cloudguard.rules.s3.encryption import S3EncryptionRule


def test_orchestrator_rejects_empty_regions():
    orchestrator = ScanOrchestrator(
        session=None,
        collectors=[],
        rules=[],
    )

    with pytest.raises(
        ValueError,
        match="At least one AWS region must be specified",
    ):
        orchestrator.run_scan(regions=[])


@mock_aws
def test_orchestrator_removes_duplicate_regions():
    from cloudguard.models import CollectionResult

    regional_calls = []

    class RegionalCollector:
        service = "ec2"
        is_global = False

        def collect(self, session, region=None):
            regional_calls.append(region)
            return CollectionResult()

    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    orchestrator = ScanOrchestrator(
        session=session,
        collectors=[RegionalCollector()],
        rules=[],
    )

    result = orchestrator.run_scan(
        regions=[
            "us-east-1",
            "ap-south-1",
            "us-east-1",
            "eu-west-1",
            "ap-south-1",
        ]
    )

    # Collectors run concurrently, so call order is not guaranteed.
    # Each unique region must be collected exactly once.
    assert Counter(regional_calls) == Counter(
        {
            "us-east-1": 1,
            "ap-south-1": 1,
            "eu-west-1": 1,
        }
    )

    # The de-duplicated region list itself keeps first-seen order.
    assert result.regions == ["us-east-1", "ap-south-1", "eu-west-1"]


@mock_aws
def test_orchestrator_scans_multiple_regions_correctly():
    from cloudguard.models import CollectionResult

    global_calls = []
    regional_calls = []

    class GlobalCollector:
        service = "s3"
        is_global = True

        def collect(self, session, region=None):
            global_calls.append(region)
            return CollectionResult()

    class RegionalCollector:
        service = "ec2"
        is_global = False

        def collect(self, session, region=None):
            regional_calls.append(region)
            return CollectionResult()

    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    orchestrator = ScanOrchestrator(
        session=session,
        collectors=[
            GlobalCollector(),
            RegionalCollector(),
        ],
        rules=[],
    )

    result = orchestrator.run_scan(regions=["us-east-1", "ap-south-1", "eu-west-1"])

    # Global collector must execute exactly once.
    assert global_calls == [None]

    # Regional collector must execute once per requested region.
    # Collectors run concurrently, so compare counts, not call order.
    assert Counter(regional_calls) == Counter(
        {
            "us-east-1": 1,
            "ap-south-1": 1,
            "eu-west-1": 1,
        }
    )

    assert result.finished_at is not None
    assert result.errors == []


@mock_aws
def test_orchestrator_evaluates_resources_despite_collection_errors():
    from cloudguard.models import (
        CollectionError,
        CollectionResult,
    )
    from cloudguard.rules.s3.encryption import S3EncryptionRule

    class PartialCollector:
        service = "s3"
        is_global = True

        def collect(self, session, region=None):
            return CollectionResult(
                resources=[
                    {
                        "bucket_name": "encrypted-bucket",
                        "encryption_enabled": True,
                    },
                    {
                        "bucket_name": "unencrypted-bucket",
                        "encryption_enabled": False,
                    },
                ],
                errors=[
                    CollectionError(
                        service="s3",
                        resource_id="restricted-bucket",
                        operation="get_bucket_encryption",
                        message="AccessDenied",
                    )
                ],
            )

    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    orchestrator = ScanOrchestrator(
        session=session,
        collectors=[PartialCollector()],
        rules=[S3EncryptionRule()],
    )

    result = orchestrator.run_scan()

    # Both successfully collected buckets must be evaluated.
    assert result.total_findings == 2
    assert result.passed_findings == 1
    assert result.failed_findings == 1

    # The collection error must also be preserved.
    assert len(result.errors) == 1
    assert "restricted-bucket" in result.errors[0]
    assert "AccessDenied" in result.errors[0]

    assert result.finished_at is not None


@mock_aws
def test_orchestrator_continues_after_rule_failure():
    from cloudguard.models import CollectionResult

    class SuccessfulCollector:
        service = "s3"
        is_global = True

        def collect(self, session, region=None):
            return CollectionResult(resources=[], errors=[])

    class FailingRule:
        service = "s3"
        rule_id = "CG-TEST-001"

        def evaluate(self, resources, region):
            raise RuntimeError("Rule evaluation failed")

    rule_execution = {"called": False}

    class WorkingRule:
        service = "s3"
        rule_id = "CG-TEST-002"

        def evaluate(self, resources, region):
            rule_execution["called"] = True
            return []

    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    orchestrator = ScanOrchestrator(
        session=session,
        collectors=[SuccessfulCollector()],
        rules=[FailingRule(), WorkingRule()],
    )

    result = orchestrator.run_scan()

    assert len(result.errors) == 1
    assert "Rule CG-TEST-001 failed" in result.errors[0]
    assert rule_execution["called"] is True
    assert result.finished_at is not None


@mock_aws
def test_orchestrator_continues_after_collector_failure():
    class FailingCollector:
        service = "s3"
        is_global = True

        def collect(self, session, region=None):
            raise RuntimeError("Access denied")

    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    orchestrator = ScanOrchestrator(
        session=session,
        collectors=[FailingCollector()],
        rules=[],
    )

    result = orchestrator.run_scan()

    assert result.finished_at is not None
    assert len(result.errors) == 1
    assert (
        "Collector s3 failed in global: RuntimeError: Access denied" in result.errors[0]
    )
    assert result.findings == []


@mock_aws
def test_orchestrator_runs_complete_scan():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    s3 = session.client("s3")

    s3.create_bucket(Bucket="scan-encrypted")
    s3.create_bucket(Bucket="scan-unencrypted")

    s3.put_bucket_encryption(
        Bucket="scan-encrypted",
        ServerSideEncryptionConfiguration={
            "Rules": [
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
            ]
        },
    )

    orchestrator = ScanOrchestrator(
        session=session,
        collectors=[S3Collector()],
        rules=[S3EncryptionRule()],
    )

    result = orchestrator.run_scan()

    assert result.account_id == "123456789012"
    assert result.total_findings == 2
    assert result.passed_findings == 1
    assert result.failed_findings == 1
    assert result.errors == []
    assert result.finished_at is not None

    assert {finding.region for finding in result.findings} == {"global"}


@mock_aws
def test_orchestrator_get_account_id():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    orchestrator = ScanOrchestrator(
        session=session,
        collectors=[],
        rules=[],
    )

    account_id = orchestrator.get_account_id()

    assert account_id == "123456789012"
    assert len(account_id) == 12


def test_orchestrator_initialization():
    collectors = [S3Collector()]
    rules = [S3EncryptionRule()]

    orchestrator = ScanOrchestrator(
        session=None,
        collectors=collectors,
        rules=rules,
    )

    assert orchestrator.session is None
    assert len(orchestrator.collectors) == 1
    assert len(orchestrator.rules) == 1
    assert isinstance(orchestrator.collectors[0], S3Collector)
    assert isinstance(orchestrator.rules[0], S3EncryptionRule)
