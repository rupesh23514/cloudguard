import boto3
import pytest
from moto import mock_aws

from cloudguard.collectors.cloudtrail import CloudTrailCollector
from cloudguard.collectors.ec2 import EC2Collector
from cloudguard.collectors.iam import IAMCollector
from cloudguard.collectors.rds import RDSCollector
from cloudguard.models import Status
from cloudguard.rules.cloudtrail.multi_region import CloudTrailMultiRegionRule
from cloudguard.rules.cost.idle_resources import IdleResourcesRule
from cloudguard.rules.iam.mfa import IAMConsoleUserMFARule
from cloudguard.rules.iam.password_policy import IAMPasswordPolicyRule
from cloudguard.rules.rds.public_access import RDSPublicAccessRule

REGION = "us-east-1"


@pytest.fixture
def session(monkeypatch):
    for name in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(name, raising=False)

    with mock_aws():
        yield boto3.Session(
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
            region_name=REGION,
        )


def by_type(resources, resource_type):
    return [r for r in resources if r["resource_type"] == resource_type]


# --------------------------------------------------
# IAM
# --------------------------------------------------


def test_iam_collector_reads_users_and_policy(session):
    iam = session.client("iam")
    iam.create_user(UserName="console-no-mfa")
    iam.create_login_profile(UserName="console-no-mfa", Password="Sup3r-secret-pw!")
    iam.create_user(UserName="api-only")
    iam.create_access_key(UserName="api-only")

    result = IAMCollector(sleep=lambda _: None).collect(session)

    assert result.errors == []

    users = {u["user_name"]: u for u in by_type(result.resources, "iam_user")}
    assert users["console-no-mfa"]["password_enabled"] is True
    assert users["console-no-mfa"]["mfa_active"] is False
    assert users["api-only"]["password_enabled"] is False
    assert users["api-only"]["access_keys"][0]["active"] is True
    assert users["api-only"]["access_keys"][0]["last_rotated"]

    policies = by_type(result.resources, "password_policy")
    assert policies == [{"resource_type": "password_policy", "policy": None}]

    statuses = {
        f.resource_id: f.status
        for f in IAMConsoleUserMFARule().evaluate(result.resources, "global")
    }
    assert statuses["console-no-mfa"] == Status.FAIL
    assert statuses["api-only"] == Status.PASS

    [policy_finding] = IAMPasswordPolicyRule().evaluate(result.resources, "global")
    assert policy_finding.status == Status.FAIL


def test_iam_collector_reads_password_policy(session):
    session.client("iam").update_account_password_policy(
        MinimumPasswordLength=14, PasswordReusePrevention=24
    )

    result = IAMCollector(sleep=lambda _: None).collect(session)
    [finding] = IAMPasswordPolicyRule().evaluate(result.resources, "global")

    assert finding.status == Status.PASS


# --------------------------------------------------
# CloudTrail
# --------------------------------------------------


def make_trail(session, name, multi_region, start=True):
    bucket = f"{name}-logs"
    session.client("s3").create_bucket(Bucket=bucket)
    cloudtrail = session.client("cloudtrail")
    cloudtrail.create_trail(
        Name=name, S3BucketName=bucket, IsMultiRegionTrail=multi_region
    )
    # Real AWS adds this selector by default; moto leaves it empty.
    cloudtrail.put_event_selectors(
        TrailName=name,
        EventSelectors=[{"ReadWriteType": "All", "IncludeManagementEvents": True}],
    )
    if start:
        cloudtrail.start_logging(Name=name)


def test_cloudtrail_no_trails_fails(session):
    result = CloudTrailCollector().collect(session)
    [finding] = CloudTrailMultiRegionRule().evaluate(result.resources, "global")

    assert result.errors == []
    assert finding.status == Status.FAIL


def test_cloudtrail_multi_region_logging_trail_passes(session):
    make_trail(session, "org-trail", multi_region=True)

    result = CloudTrailCollector().collect(session)
    [account] = result.resources
    [finding] = CloudTrailMultiRegionRule().evaluate(result.resources, "global")

    assert account["complete"] is True
    assert account["trails"][0]["is_multi_region"] is True
    assert account["trails"][0]["is_logging"] is True
    assert finding.status == Status.PASS


def test_cloudtrail_single_region_trail_fails(session):
    make_trail(session, "local-trail", multi_region=False)

    result = CloudTrailCollector().collect(session)
    [finding] = CloudTrailMultiRegionRule().evaluate(result.resources, "global")

    assert finding.status == Status.FAIL


# --------------------------------------------------
# RDS
# --------------------------------------------------


def test_rds_collector_reports_public_instances(session):
    rds = session.client("rds")
    for name, public in (("public-db", True), ("private-db", False)):
        rds.create_db_instance(
            DBInstanceIdentifier=name,
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            MasterUsername="admin_user",
            MasterUserPassword="not-a-real-pw-123",
            AllocatedStorage=20,
            PubliclyAccessible=public,
        )

    result = RDSCollector().collect(session, REGION)
    statuses = {
        f.resource_id: f.status
        for f in RDSPublicAccessRule().evaluate(result.resources, REGION)
    }

    assert result.errors == []
    assert statuses == {"public-db": Status.FAIL, "private-db": Status.PASS}


# --------------------------------------------------
# EC2 idle resources
# --------------------------------------------------


def test_ec2_collector_finds_idle_eip_and_volume(session):
    ec2 = session.client("ec2")
    volume_id = ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=1)["VolumeId"]
    allocation_id = ec2.allocate_address(Domain="vpc")["AllocationId"]

    result = EC2Collector().collect(session, REGION)
    statuses = {
        f.resource_id: f.status
        for f in IdleResourcesRule().evaluate(result.resources, REGION)
    }

    assert statuses[volume_id] == Status.FAIL
    assert statuses[allocation_id] == Status.FAIL
