"""
VPC and networking resource collectors.

Covers: VPCs, Subnets, Route Tables, Internet Gateways, NAT Gateways,
        Security Groups.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from aws_tf_diff.discovery.base import BaseCollector, aws_retry
from aws_tf_diff.models.aws_resource import AWSResource

logger = logging.getLogger(__name__)


class VPCCollector(BaseCollector):
    """
    Collects all VPC-related networking resources in one pass.

    Each resource type is collected independently so failures in one do not
    abort collection of others.
    """

    SERVICE = "ec2"
    RESOURCE_TYPES = ["vpc", "subnet", "route-table", "internet-gateway", "natgateway", "security-group"]

    def collect(self) -> list[AWSResource]:
        client = self._client("ec2")
        resources: list[AWSResource] = []

        collectors = [
            ("VPCs",              self._collect_vpcs),
            ("Subnets",           self._collect_subnets),
            ("Route tables",      self._collect_route_tables),
            ("Internet gateways", self._collect_internet_gateways),
            ("NAT gateways",      self._collect_nat_gateways),
            ("Security groups",   self._collect_security_groups),
        ]

        for label, fn in collectors:
            try:
                found = fn(client)
                resources.extend(found)
                logger.info(
                    "%s collected",
                    label,
                    extra={"region": self._region, "count": len(found)},
                )
            except Exception as exc:
                logger.warning(
                    "%s collection failed", label,
                    extra={"region": self._region, "error": str(exc)},
                )

        return resources

    # ------------------------------------------------------------------
    # VPCs
    # ------------------------------------------------------------------

    @aws_retry
    def _collect_vpcs(self, client: Any) -> list[AWSResource]:
        resources = []
        now = datetime.now(timezone.utc)
        paginator = client.get_paginator("describe_vpcs")

        for page in paginator.paginate():
            for vpc in page.get("Vpcs", []):
                tags = self._tags_to_dict(vpc.get("Tags", []))
                vpc_id = vpc["VpcId"]
                arn = f"arn:aws:ec2:{self._region}:{self._account_id}:vpc/{vpc_id}"

                resources.append(AWSResource(
                    service=self.SERVICE,
                    resource_type="vpc",
                    arn=arn,
                    resource_id=vpc_id,
                    name=self._name_from_tags(tags),
                    tags=tags,
                    region=self._region,
                    account_id=self._account_id,
                    attributes={
                        "cidr_block": vpc.get("CidrBlock"),
                        "state": vpc.get("State"),
                        "is_default": vpc.get("IsDefault"),
                        "dhcp_options_id": vpc.get("DhcpOptionsId"),
                        "instance_tenancy": vpc.get("InstanceTenancy"),
                        "ipv6_cidr_blocks": [
                            a.get("Ipv6CidrBlock")
                            for a in vpc.get("Ipv6CidrBlockAssociationSet", [])
                            if a.get("Ipv6CidrBlock")
                        ],
                    },
                    discovery_timestamp=now,
                ))
        return resources

    # ------------------------------------------------------------------
    # Subnets
    # ------------------------------------------------------------------

    @aws_retry
    def _collect_subnets(self, client: Any) -> list[AWSResource]:
        resources = []
        now = datetime.now(timezone.utc)
        paginator = client.get_paginator("describe_subnets")

        for page in paginator.paginate():
            for subnet in page.get("Subnets", []):
                tags = self._tags_to_dict(subnet.get("Tags", []))
                subnet_id = subnet["SubnetId"]
                arn = subnet.get(
                    "SubnetArn",
                    f"arn:aws:ec2:{self._region}:{self._account_id}:subnet/{subnet_id}",
                )

                resources.append(AWSResource(
                    service=self.SERVICE,
                    resource_type="subnet",
                    arn=arn,
                    resource_id=subnet_id,
                    name=self._name_from_tags(tags),
                    tags=tags,
                    region=self._region,
                    account_id=self._account_id,
                    attributes={
                        "vpc_id": subnet.get("VpcId"),
                        "cidr_block": subnet.get("CidrBlock"),
                        "availability_zone": subnet.get("AvailabilityZone"),
                        "availability_zone_id": subnet.get("AvailabilityZoneId"),
                        "map_public_ip_on_launch": subnet.get("MapPublicIpOnLaunch"),
                        "state": subnet.get("State"),
                        "available_ip_address_count": subnet.get("AvailableIpAddressCount"),
                        "default_for_az": subnet.get("DefaultForAz"),
                    },
                    discovery_timestamp=now,
                ))
        return resources

    # ------------------------------------------------------------------
    # Route tables
    # ------------------------------------------------------------------

    @aws_retry
    def _collect_route_tables(self, client: Any) -> list[AWSResource]:
        resources = []
        now = datetime.now(timezone.utc)
        paginator = client.get_paginator("describe_route_tables")

        for page in paginator.paginate():
            for rt in page.get("RouteTables", []):
                tags = self._tags_to_dict(rt.get("Tags", []))
                rt_id = rt["RouteTableId"]

                resources.append(AWSResource(
                    service=self.SERVICE,
                    resource_type="route-table",
                    arn=None,
                    resource_id=rt_id,
                    name=self._name_from_tags(tags),
                    tags=tags,
                    region=self._region,
                    account_id=self._account_id,
                    attributes={
                        "vpc_id": rt.get("VpcId"),
                        "associations": [
                            {
                                "subnet_id": a.get("SubnetId"),
                                "main": a.get("Main"),
                                "association_state": a.get("AssociationState", {}).get("State"),
                            }
                            for a in rt.get("Associations", [])
                        ],
                        "routes": [
                            {
                                "destination_cidr_block": r.get("DestinationCidrBlock"),
                                "gateway_id": r.get("GatewayId"),
                                "nat_gateway_id": r.get("NatGatewayId"),
                                "state": r.get("State"),
                            }
                            for r in rt.get("Routes", [])
                        ],
                    },
                    discovery_timestamp=now,
                ))
        return resources

    # ------------------------------------------------------------------
    # Internet Gateways
    # ------------------------------------------------------------------

    @aws_retry
    def _collect_internet_gateways(self, client: Any) -> list[AWSResource]:
        resources = []
        now = datetime.now(timezone.utc)
        paginator = client.get_paginator("describe_internet_gateways")

        for page in paginator.paginate():
            for igw in page.get("InternetGateways", []):
                tags = self._tags_to_dict(igw.get("Tags", []))
                igw_id = igw["InternetGatewayId"]
                attached_vpcs = [
                    a["VpcId"]
                    for a in igw.get("Attachments", [])
                    if a.get("VpcId")
                ]

                resources.append(AWSResource(
                    service=self.SERVICE,
                    resource_type="internet-gateway",
                    arn=None,
                    resource_id=igw_id,
                    name=self._name_from_tags(tags),
                    tags=tags,
                    region=self._region,
                    account_id=self._account_id,
                    attributes={
                        "attached_vpc_ids": attached_vpcs,
                        "owner_id": igw.get("OwnerId"),
                    },
                    discovery_timestamp=now,
                ))
        return resources

    # ------------------------------------------------------------------
    # NAT Gateways
    # ------------------------------------------------------------------

    @aws_retry
    def _collect_nat_gateways(self, client: Any) -> list[AWSResource]:
        resources = []
        now = datetime.now(timezone.utc)
        paginator = client.get_paginator("describe_nat_gateways")

        for page in paginator.paginate(Filter=[{"Name": "state", "Values": ["available", "pending"]}]):
            for ngw in page.get("NatGateways", []):
                tags = self._tags_to_dict(ngw.get("Tags", []))
                ngw_id = ngw["NatGatewayId"]

                resources.append(AWSResource(
                    service=self.SERVICE,
                    resource_type="natgateway",
                    arn=None,
                    resource_id=ngw_id,
                    name=self._name_from_tags(tags),
                    tags=tags,
                    region=self._region,
                    account_id=self._account_id,
                    attributes={
                        "subnet_id": ngw.get("SubnetId"),
                        "vpc_id": ngw.get("VpcId"),
                        "state": ngw.get("State"),
                        "connectivity_type": ngw.get("ConnectivityType"),
                        "allocation_id": (
                            ngw.get("NatGatewayAddresses", [{}])[0].get("AllocationId")
                            if ngw.get("NatGatewayAddresses") else None
                        ),
                        "public_ip": (
                            ngw.get("NatGatewayAddresses", [{}])[0].get("PublicIp")
                            if ngw.get("NatGatewayAddresses") else None
                        ),
                    },
                    discovery_timestamp=now,
                ))
        return resources

    # ------------------------------------------------------------------
    # Security Groups
    # ------------------------------------------------------------------

    @aws_retry
    def _collect_security_groups(self, client: Any) -> list[AWSResource]:
        resources = []
        now = datetime.now(timezone.utc)
        paginator = client.get_paginator("describe_security_groups")

        for page in paginator.paginate():
            for sg in page.get("SecurityGroups", []):
                tags = self._tags_to_dict(sg.get("Tags", []))
                sg_id = sg["GroupId"]
                arn = (
                    f"arn:aws:ec2:{self._region}:{self._account_id}"
                    f":security-group/{sg_id}"
                )

                # Summarise rules (ingress/egress) — include protocol/port/cidr
                # but NOT any secret-looking values.
                def _summarise_rules(rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
                    result = []
                    for rule in rules:
                        result.append({
                            "protocol": rule.get("IpProtocol"),
                            "from_port": rule.get("FromPort"),
                            "to_port": rule.get("ToPort"),
                            "cidr_ipv4": [r.get("CidrIp") for r in rule.get("IpRanges", [])],
                            "cidr_ipv6": [r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])],
                            "sg_references": [
                                p.get("GroupId")
                                for p in rule.get("UserIdGroupPairs", [])
                            ],
                        })
                    return result

                resources.append(AWSResource(
                    service=self.SERVICE,
                    resource_type="security-group",
                    arn=arn,
                    resource_id=sg_id,
                    name=sg.get("GroupName"),
                    tags=tags,
                    region=self._region,
                    account_id=self._account_id,
                    attributes={
                        "vpc_id": sg.get("VpcId"),
                        "description": sg.get("Description"),
                        "ingress_rules": _summarise_rules(sg.get("IpPermissions", [])),
                        "egress_rules": _summarise_rules(sg.get("IpPermissionsEgress", [])),
                    },
                    discovery_timestamp=now,
                ))
        return resources
