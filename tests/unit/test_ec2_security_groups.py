
import pytest

from cloudguard.models import Severity, Status
from cloudguard.rules.ec2.security_groups import EC2SecurityGroupRule


@pytest.fixture
def rule():
    return EC2SecurityGroupRule()


def make_security_group(
    group_id="sg-test123",
    permissions=None,
):
    """Create normalized security group data for rule testing."""
    return {
        "resource_type": "security_group",
        "group_id": group_id,
        "group_name": "test-security-group",
        "ip_permissions": permissions if permissions is not None else [],
    }


def make_permission(
    protocol="tcp",
    from_port=22,
    to_port=22,
    ipv4_ranges=None,
    ipv6_ranges=None,
):
    """Create an inbound security group permission."""
    permission = {
        "IpProtocol": protocol,
        "IpRanges": ipv4_ranges if ipv4_ranges is not None else [],
        "Ipv6Ranges": ipv6_ranges if ipv6_ranges is not None else [],
    }

    if from_port is not None:
        permission["FromPort"] = from_port

    if to_port is not None:
        permission["ToPort"] = to_port

    return permission


def test_public_ipv4_ssh_access_fails(rule):
    permission = make_permission(
        protocol="tcp",
        from_port=22,
        to_port=22,
        ipv4_ranges=[{"CidrIp": "0.0.0.0/0"}],
    )

    findings = rule.evaluate(
        [make_security_group(permissions=[permission])],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert findings[0].severity == Severity.HIGH
    assert findings[0].resource_id == "sg-test123"
    assert "SSH (22)" in findings[0].description


def test_public_ipv6_rdp_access_fails(rule):
    permission = make_permission(
        protocol="tcp",
        from_port=3389,
        to_port=3389,
        ipv6_ranges=[{"CidrIpv6": "::/0"}],
    )

    findings = rule.evaluate(
        [make_security_group(permissions=[permission])],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert "RDP (3389)" in findings[0].description


def test_restricted_ipv4_access_passes(rule):
    permission = make_permission(
        protocol="tcp",
        from_port=22,
        to_port=22,
        ipv4_ranges=[{"CidrIp": "203.0.113.0/24"}],
    )

    findings = rule.evaluate(
        [make_security_group(permissions=[permission])],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.PASS


def test_restricted_ipv6_access_passes(rule):
    permission = make_permission(
        protocol="tcp",
        from_port=3389,
        to_port=3389,
        ipv6_ranges=[{"CidrIpv6": "2001:db8::/64"}],
    )

    findings = rule.evaluate(
        [make_security_group(permissions=[permission])],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.PASS


def test_port_range_containing_ssh_fails(rule):
    permission = make_permission(
        protocol="tcp",
        from_port=20,
        to_port=23,
        ipv4_ranges=[{"CidrIp": "0.0.0.0/0"}],
    )

    findings = rule.evaluate(
        [make_security_group(permissions=[permission])],
        "us-east-1",
    )

    assert findings[0].status == Status.FAIL
    assert "SSH (22)" in findings[0].description


def test_port_range_not_containing_sensitive_ports_passes(rule):
    permission = make_permission(
        protocol="tcp",
        from_port=80,
        to_port=443,
        ipv4_ranges=[{"CidrIp": "0.0.0.0/0"}],
    )

    findings = rule.evaluate(
        [make_security_group(permissions=[permission])],
        "us-east-1",
    )

    assert findings[0].status == Status.PASS


def test_all_protocols_public_access_fails(rule):
    permission = make_permission(
        protocol="-1",
        from_port=None,
        to_port=None,
        ipv4_ranges=[{"CidrIp": "0.0.0.0/0"}],
    )

    findings = rule.evaluate(
        [make_security_group(permissions=[permission])],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert "SSH (22)" in findings[0].description
    assert "RDP (3389)" in findings[0].description


def test_both_sensitive_ports_produce_one_finding(rule):
    ssh_permission = make_permission(
        from_port=22,
        to_port=22,
        ipv4_ranges=[{"CidrIp": "0.0.0.0/0"}],
    )

    rdp_permission = make_permission(
        from_port=3389,
        to_port=3389,
        ipv4_ranges=[{"CidrIp": "0.0.0.0/0"}],
    )

    findings = rule.evaluate(
        [
            make_security_group(
                permissions=[ssh_permission, rdp_permission]
            )
        ],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.FAIL
    assert "SSH (22)" in findings[0].description
    assert "RDP (3389)" in findings[0].description


def test_security_group_without_ingress_rules_passes(rule):
    findings = rule.evaluate(
        [make_security_group(permissions=[])],
        "us-east-1",
    )

    assert len(findings) == 1
    assert findings[0].status == Status.PASS


def test_non_security_group_resources_are_ignored(rule):
    resources = [
        {
            "resource_type": "ebs_volume",
            "volume_id": "vol-test123",
            "encrypted": False,
        }
    ]

    findings = rule.evaluate(resources, "us-east-1")

    assert findings == []


def test_invalid_permissions_type_raises_type_error(rule):
    resource = make_security_group(permissions="invalid")

    with pytest.raises(TypeError, match="Invalid inbound permissions"):
        rule.evaluate([resource], "us-east-1")


def test_invalid_permission_object_raises_type_error(rule):
    resource = make_security_group(permissions=["invalid"])

    with pytest.raises(TypeError, match="Invalid permission"):
        rule.evaluate([resource], "us-east-1")


def test_invalid_port_range_raises_value_error(rule):
    permission = make_permission(
        from_port=3389,
        to_port=22,
        ipv4_ranges=[{"CidrIp": "0.0.0.0/0"}],
    )

    with pytest.raises(ValueError, match="Invalid security group port range"):
        rule.evaluate(
            [make_security_group(permissions=[permission])],
            "us-east-1",
        )


def test_invalid_protocol_type_raises_type_error(rule):
    permission = make_permission(protocol=6)

    with pytest.raises(TypeError, match="invalid protocol"):
        rule.evaluate(
            [make_security_group(permissions=[permission])],
            "us-east-1",
        )


def test_invalid_group_id_raises_value_error(rule):
    resource = make_security_group(group_id="", permissions=[])

    with pytest.raises(ValueError, match="valid group_id"):
        rule.evaluate([resource], "us-east-1")
