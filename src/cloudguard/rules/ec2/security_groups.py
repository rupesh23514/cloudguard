
from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class EC2SecurityGroupRule(Rule):
    """Detect SSH and RDP access exposed to the public internet."""

    rule_id: ClassVar[str] = "CG-EC2-001"
    title: ClassVar[str] = "EC2 security group exposes SSH or RDP publicly"
    severity: ClassVar[Severity] = Severity.HIGH
    service: ClassVar[str] = "ec2"

    description: ClassVar[str] = (
        "Checks whether security groups allow public inbound access "
        "to SSH (22) or RDP (3389)."
    )

    remediation: ClassVar[str] = (
        "Restrict SSH and RDP access to trusted IP addresses or private "
        "network ranges. Avoid allowing access from 0.0.0.0/0 or ::/0."
    )

    compliance: ClassVar[list[str]] = [
        "CIS AWS Foundations Benchmark 5.2 (SSH)"
    ]

    SENSITIVE_PORTS: ClassVar[dict[int, str]] = {
        22: "SSH",
        3389: "RDP",
    }

    PUBLIC_IPV4: ClassVar[str] = "0.0.0.0/0"
    PUBLIC_IPV6: ClassVar[str] = "::/0"

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:
        """Evaluate collected security groups for public SSH/RDP access."""

        findings = []

        for resource in resources:
            if resource.get("resource_type") != "security_group":
                continue

            group_id = resource.get("group_id")

            if not isinstance(group_id, str) or not group_id:
                raise ValueError(
                    "Security group must have a valid group_id"
                )

            permissions = resource.get("ip_permissions")

            if not isinstance(permissions, list):
                raise TypeError(
                    f"Invalid inbound permissions for security group "
                    f"{group_id}"
                )

            exposed_ports = set()

            for permission in permissions:
                if not isinstance(permission, dict):
                    raise TypeError(
                        f"Invalid permission in security group {group_id}"
                    )

                exposed_ports.update(
                    self._find_publicly_exposed_ports(permission)
                )

            if not exposed_ports:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.severity,
                        status=Status.PASS,
                        service=self.service,
                        region=region,
                        resource_id=group_id,
                        description=(
                            f"Security group {group_id} does not expose "
                            "SSH or RDP to the public internet."
                        ),
                        remediation="No action required.",
                        compliance=self.compliance,
                    )
                )
                continue

            port_details = ", ".join(
                f"{self.SENSITIVE_PORTS[port]} ({port})"
                for port in sorted(exposed_ports)
            )

            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    severity=self.severity,
                    status=Status.FAIL,
                    service=self.service,
                    region=region,
                    resource_id=group_id,
                    description=(
                        f"Security group {group_id} exposes "
                        f"{port_details} to the public internet."
                    ),
                    remediation=self.remediation,
                    compliance=self.compliance,
                )
            )

        return findings

    def _find_publicly_exposed_ports(
        self,
        permission: dict[str, Any],
    ) -> set[int]:
        """Find sensitive ports exposed through a public CIDR."""

        protocol = permission.get("IpProtocol")

        if not isinstance(protocol, str):
            raise TypeError(
                "Security group permission has invalid protocol"
            )

        if protocol == "-1":
            candidate_ports = set(self.SENSITIVE_PORTS)

        elif protocol in ("tcp", "6", "udp", "17"):
            from_port = permission.get("FromPort")
            to_port = permission.get("ToPort")

            if (
                isinstance(from_port, bool)
                or isinstance(to_port, bool)
                or not isinstance(from_port, int)
                or not isinstance(to_port, int)
                or not (0 <= from_port <= to_port <= 65535)
            ):
                raise ValueError("Invalid security group port range")

            candidate_ports = {
                port
                for port in self.SENSITIVE_PORTS
                if from_port <= port <= to_port
            }

        else:
            return set()

        ipv4_ranges = permission.get("IpRanges", [])
        ipv6_ranges = permission.get("Ipv6Ranges", [])

        if not isinstance(ipv4_ranges, list):
            raise TypeError("Invalid IPv4 ranges in security group permission")

        if not isinstance(ipv6_ranges, list):
            raise TypeError("Invalid IPv6 ranges in security group permission")

        public_access = any(
            isinstance(entry, dict)
            and entry.get("CidrIp") == self.PUBLIC_IPV4
            for entry in ipv4_ranges
        )

        public_access = public_access or any(
            isinstance(entry, dict)
            and entry.get("CidrIpv6") == self.PUBLIC_IPV6
            for entry in ipv6_ranges
        )

        if public_access:
            return candidate_ports

        return set()
