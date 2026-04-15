"""
Elastic Load Balancer collector.

Discovers ALBs and NLBs (ELBv2) and Classic ELBs (ELBv1).
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from aws_tf_diff.discovery.base import BaseCollector, aws_retry
from aws_tf_diff.models.aws_resource import AWSResource

logger = logging.getLogger(__name__)


class ELBCollector(BaseCollector):
    """Collects both ELBv2 (ALB/NLB) and Classic ELBs."""

    SERVICE = "elbv2"
    RESOURCE_TYPES = ["loadbalancer"]

    def collect(self) -> list[AWSResource]:
        resources: list[AWSResource] = []

        try:
            resources.extend(self._collect_elbv2())
        except Exception as exc:
            logger.warning(
                "ELBv2 collection failed",
                extra={"region": self._region, "error": str(exc)},
            )

        try:
            resources.extend(self._collect_classic_elb())
        except Exception as exc:
            logger.warning(
                "Classic ELB collection failed",
                extra={"region": self._region, "error": str(exc)},
            )

        logger.info(
            "Load balancers collected",
            extra={"region": self._region, "count": len(resources)},
        )
        return resources

    # ------------------------------------------------------------------
    # ELBv2 (ALB / NLB / GWLB)
    # ------------------------------------------------------------------

    @aws_retry
    def _collect_elbv2(self) -> list[AWSResource]:
        client = self._client("elbv2")
        paginator = client.get_paginator("describe_load_balancers")
        resources: list[AWSResource] = []
        now = datetime.now(timezone.utc)

        for page in paginator.paginate():
            for lb in page.get("LoadBalancers", []):
                lb_arn = lb["LoadBalancerArn"]
                lb_name = lb["LoadBalancerName"]

                # Tags — ELBv2 supports up to 20 ARNs per describe_tags call
                tags: dict[str, str] = {}
                try:
                    tag_resp = client.describe_tags(ResourceArns=[lb_arn])
                    for td in tag_resp.get("TagDescriptions", []):
                        tags = self._tags_to_dict(td.get("Tags", []))
                except Exception:
                    pass

                resources.append(AWSResource(
                    service=self.SERVICE,
                    resource_type="loadbalancer",
                    arn=lb_arn,
                    resource_id=lb_arn,  # ELBv2 ARN is the canonical ID
                    name=lb_name,
                    tags=tags,
                    region=self._region,
                    account_id=self._account_id,
                    attributes={
                        "type": lb.get("Type"),          # "application" | "network" | "gateway"
                        "scheme": lb.get("Scheme"),       # "internet-facing" | "internal"
                        "state": lb.get("State", {}).get("Code"),
                        "dns_name": lb.get("DNSName"),
                        "vpc_id": lb.get("VpcId"),
                        "availability_zones": [
                            az.get("ZoneName")
                            for az in lb.get("AvailabilityZones", [])
                        ],
                        "security_groups": lb.get("SecurityGroups", []),
                        "ip_address_type": lb.get("IpAddressType"),
                    },
                    discovery_timestamp=now,
                ))

        return resources

    # ------------------------------------------------------------------
    # Classic ELB (ELBv1)
    # ------------------------------------------------------------------

    @aws_retry
    def _collect_classic_elb(self) -> list[AWSResource]:
        client = self._client("elb")
        paginator = client.get_paginator("describe_load_balancers")
        resources: list[AWSResource] = []
        now = datetime.now(timezone.utc)

        for page in paginator.paginate():
            for lb in page.get("LoadBalancerDescriptions", []):
                lb_name = lb["LoadBalancerName"]
                arn = (
                    f"arn:aws:elasticloadbalancing:{self._region}:{self._account_id}"
                    f":loadbalancer/{lb_name}"
                )

                resources.append(AWSResource(
                    service="elb",
                    resource_type="loadbalancer",
                    arn=arn,
                    resource_id=lb_name,
                    name=lb_name,
                    tags={},
                    region=self._region,
                    account_id=self._account_id,
                    attributes={
                        "dns_name": lb.get("DNSName"),
                        "scheme": lb.get("Scheme"),
                        "vpc_id": lb.get("VPCId"),
                        "availability_zones": lb.get("AvailabilityZones", []),
                        "listener_count": len(lb.get("ListenerDescriptions", [])),
                        "health_check_target": lb.get("HealthCheck", {}).get("Target"),
                    },
                    discovery_timestamp=now,
                ))

        return resources
