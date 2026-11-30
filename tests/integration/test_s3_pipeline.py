
from datetime import UTC, datetime

import boto3
from moto import mock_aws

from cloudguard.collectors.s3 import S3Collector
from cloudguard.models import ScanResult, Status
from cloudguard.rules.s3.encryption import S3EncryptionRule


@mock_aws
def test_complete_s3_scanning_pipeline():
    # 1. Create a simulated AWS session.
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    s3 = session.client("s3")

    # 2. Create two buckets.
    s3.create_bucket(Bucket="company-encrypted")
    s3.create_bucket(Bucket="company-unencrypted")

    # 3. Enable default encryption on one bucket.
    s3.put_bucket_encryption(
        Bucket="company-encrypted",
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "AES256"
                    }
                }
            ]
        },
    )

    # 4. Collect AWS resource information.
    collector = S3Collector()
    collection_result = collector.collect(session)

    assert len(collection_result.resources) == 2
    assert collection_result.errors == []

    # 5. Evaluate the collected resources using the security rule.
    rule = S3EncryptionRule()

    findings = rule.evaluate(
        resources=collection_result.resources,
        region="us-east-1",
    )

    # 6. Aggregate the findings into a scan result.
    scan_result = ScanResult(
        account_id="123456789012",
        started_at=datetime.now(UTC),
        finished_at=datetime.now(UTC),
        findings=findings,
        errors=[
            error.message
            for error in collection_result.errors
        ],
    )

    # 7. Verify the complete pipeline.
    assert scan_result.total_findings == 2
    assert scan_result.passed_findings == 1
    assert scan_result.failed_findings == 1
    assert scan_result.errors == []

    findings_by_resource = {
        finding.resource_id: finding.status
        for finding in scan_result.findings
    }

    assert (
        findings_by_resource["company-encrypted"]
        == Status.PASS
    )

    assert (
        findings_by_resource["company-unencrypted"]
        == Status.FAIL
    )
