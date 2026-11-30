
import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudguard.collectors.s3 import S3Collector


@mock_aws
def test_collector_continues_after_access_denied(monkeypatch):
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    s3 = session.client("s3")

    s3.create_bucket(Bucket="bucket-a")
    s3.create_bucket(Bucket="bucket-b")
    s3.create_bucket(Bucket="bucket-c")

    original_method = s3.get_bucket_encryption

    def mock_get_bucket_encryption(*, Bucket):
        if Bucket == "bucket-b":
            raise ClientError(
                {
                    "Error": {
                        "Code": "AccessDenied",
                        "Message": "Access denied for testing",
                    }
                },
                "GetBucketEncryption",
            )

        return original_method(Bucket=Bucket)

    monkeypatch.setattr(
        session,
        "client",
        lambda service_name, **kwargs: s3,
    )

    monkeypatch.setattr(
        s3,
        "get_bucket_encryption",
        mock_get_bucket_encryption,
    )

    collector = S3Collector()
    result = collector.collect(session)

    # All three buckets should be collected.
    assert len(result.resources) == 3

    # The failed encryption check should remain unavailable.
    bucket_b = next(
        resource
        for resource in result.resources
        if resource["bucket_name"] == "bucket-b"
    )

    assert bucket_b["encryption_enabled"] is None

    # Other checks should still be collected.
    assert bucket_b["block_public_access"] is not None
    assert bucket_b["versioning_status"] is None

    # The API failure should be recorded.
    assert len(result.errors) == 1
    assert result.errors[0].resource_id == "bucket-b"
    assert result.errors[0].operation == "get_bucket_encryption"
    assert "AccessDenied" in result.errors[0].message




@mock_aws
def test_collect_buckets_with_and_without_encryption():
    # Create a simulated AWS session.
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    s3 = session.client("s3")

    # Create two test buckets.
    s3.create_bucket(Bucket="encrypted-test-bucket")
    s3.create_bucket(Bucket="unencrypted-test-bucket")

    # Enable default encryption on the first bucket.
    s3.put_bucket_encryption(
        Bucket="encrypted-test-bucket",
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

    collector = S3Collector()

    result = collector.collect(session)

    # Convert the list into a dictionary for easier assertions.
    results = {
    resource["bucket_name"]: resource["encryption_enabled"]
    for resource in result.resources
}

    assert results["encrypted-test-bucket"] is True
    assert results["unencrypted-test-bucket"] is False
    assert result.errors == []
    assert len(result.resources) == 2


@mock_aws
def test_collect_when_no_buckets_exist():
    session = boto3.Session(
        aws_access_key_id="testing",
        aws_secret_access_key="testing",
        region_name="us-east-1",
    )

    collector = S3Collector()
    result = collector.collect(session)

    assert result.resources == []
    assert result.errors == []


def test_collector_metadata():
    collector = S3Collector()

    assert collector.service == "s3"
    assert collector.is_global is True
