from cloudguard.collectors.cloudtrail import _has_all_management_events
from cloudguard.models import Status
from cloudguard.rules.cloudtrail.multi_region import CloudTrailMultiRegionRule
from cloudguard.rules.cost.idle_resources import IdleResourcesRule
from cloudguard.rules.rds.public_access import RDSPublicAccessRule

# --------------------------------------------------
# CG-CT-001
# --------------------------------------------------


def trail(name="main", multi=True, logging=True, mgmt=True):
    return {
        "name": name,
        "arn": f"arn:aws:cloudtrail:us-east-1:123456789012:trail/{name}",
        "home_region": "us-east-1",
        "is_multi_region": multi,
        "is_logging": logging,
        "management_events_all": mgmt,
    }


def account(trails, complete=True):
    return [
        {"resource_type": "cloudtrail_account", "trails": trails, "complete": complete}
    ]


def test_compliant_trail_passes():
    findings = CloudTrailMultiRegionRule().evaluate(account([trail()]), "global")

    assert len(findings) == 1
    assert findings[0].status == Status.PASS
    assert "main" in findings[0].description


def test_no_trails_fails():
    findings = CloudTrailMultiRegionRule().evaluate(account([]), "global")

    assert findings[0].status == Status.FAIL
    assert "No CloudTrail trails exist" in findings[0].description


def test_single_region_trail_fails():
    findings = CloudTrailMultiRegionRule().evaluate(
        account([trail(multi=False)]), "global"
    )

    assert findings[0].status == Status.FAIL


def test_stopped_trail_fails():
    findings = CloudTrailMultiRegionRule().evaluate(
        account([trail(logging=False)]), "global"
    )

    assert findings[0].status == Status.FAIL


def test_incomplete_collection_is_error_not_fail():
    findings = CloudTrailMultiRegionRule().evaluate(
        account([trail(logging=None)], complete=False), "global"
    )

    assert findings[0].status == Status.ERROR


def test_one_good_trail_passes_even_if_collection_incomplete():
    findings = CloudTrailMultiRegionRule().evaluate(
        account([trail(), trail("other", logging=None)], complete=False),
        "global",
    )

    assert findings[0].status == Status.PASS


def test_management_event_selector_parsing():
    assert _has_all_management_events(
        {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]}
    )
    assert not _has_all_management_events(
        {
            "EventSelectors": [
                {"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}
            ]
        }
    )
    assert _has_all_management_events(
        {
            "AdvancedEventSelectors": [
                {
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Management"]}
                    ]
                }
            ]
        }
    )
    assert not _has_all_management_events(
        {
            "AdvancedEventSelectors": [
                {
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Management"]},
                        {"Field": "readOnly", "Equals": ["true"]},
                    ]
                }
            ]
        }
    )
    assert not _has_all_management_events({})


# --------------------------------------------------
# CG-RDS-001
# --------------------------------------------------


def db(public):
    return {
        "resource_type": "db_instance",
        "db_instance_id": "orders-db",
        "engine": "postgres",
        "publicly_accessible": public,
    }


def test_public_rds_fails():
    findings = RDSPublicAccessRule().evaluate([db(True)], "ap-south-1")

    assert findings[0].status == Status.FAIL
    assert findings[0].region == "ap-south-1"
    assert findings[0].resource_id == "orders-db"


def test_private_rds_passes():
    assert (
        RDSPublicAccessRule().evaluate([db(False)], "ap-south-1")[0].status
        == Status.PASS
    )


def test_unknown_rds_exposure_is_error():
    assert (
        RDSPublicAccessRule().evaluate([db(None)], "ap-south-1")[0].status
        == Status.ERROR
    )


# --------------------------------------------------
# CG-COST-001
# --------------------------------------------------


def test_idle_volume_and_ip_fail_in_use_pass():
    resources = [
        {"resource_type": "ebs_volume", "volume_id": "vol-idle", "state": "available"},
        {"resource_type": "ebs_volume", "volume_id": "vol-used", "state": "in-use"},
        {
            "resource_type": "elastic_ip",
            "allocation_id": "eipalloc-idle",
            "public_ip": "203.0.113.10",
            "association_id": None,
        },
        {
            "resource_type": "elastic_ip",
            "allocation_id": "eipalloc-used",
            "public_ip": "203.0.113.11",
            "association_id": "eipassoc-1",
        },
        {"resource_type": "security_group", "group_id": "sg-1"},
    ]

    findings = IdleResourcesRule().evaluate(resources, "us-east-1")
    statuses = {finding.resource_id: finding.status for finding in findings}

    assert statuses == {
        "vol-idle": Status.FAIL,
        "vol-used": Status.PASS,
        "eipalloc-idle": Status.FAIL,
        "eipalloc-used": Status.PASS,
    }
