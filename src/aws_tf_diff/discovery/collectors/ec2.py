"""
EC2 instance collector.

Discovers all EC2 instances in a region (all states: running, stopped, etc.).
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from aws_tf_diff.discovery.base import BaseCollector, aws_retry
from aws_tf_diff.models.aws_resource import AWSResource

logger = logging.getLogger(__name__)


class EC2Collector(BaseCollector):
    SERVICE = "ec2"
    RESOURCE_TYPES = ["instance"]

    def collect(self) -> list[AWSResource]:
        client = self._client("ec2")
        resources: list[AWSResource] = []

        try:
            resources.extend(self._collect_instances(client))
        except Exception as exc:
            logger.warning(
                "EC2 instance collection failed",
                extra={"region": self._region, "error": str(exc)},
            )
        return resources

    @aws_retry
    def _collect_instances(self, client: Any) -> list[AWSResource]:
        paginator = client.get_paginator("describe_instances")
        resources: list[AWSResource] = []
        now = datetime.now(timezone.utc)

        for page in paginator.paginate():
            for reservation in page.get("Reservations", []):
                for inst in reservation.get("Instances", []):
                    tags = self._tags_to_dict(inst.get("Tags", []))
                    name = self._name_from_tags(tags)
                    instance_id = inst["InstanceId"]

                    # Build ARN (EC2 instance ARN format)
                    arn = (
                        f"arn:aws:ec2:{self._region}:{self._account_id}"
                        f":instance/{instance_id}"
                    )

                    attributes: dict[str, Any] = {
                        "instance_type": inst.get("InstanceType"),
                        "state": inst.get("State", {}).get("Name"),
                        "ami_id": inst.get("ImageId"),
                        "key_name": inst.get("KeyName"),
                        "vpc_id": inst.get("VpcId"),
                        "subnet_id": inst.get("SubnetId"),
                        "private_ip_address": inst.get("PrivateIpAddress"),
                        "public_ip_address": inst.get("PublicIpAddress"),
                        "platform": inst.get("Platform"),
                        "architecture": inst.get("Architecture"),
                        "tenancy": inst.get("Placement", {}).get("Tenancy"),
                        "availability_zone": inst.get("Placement", {}).get("AvailabilityZone"),
                        "security_group_ids": [
                            sg["GroupId"]
                            for sg in inst.get("SecurityGroups", [])
                        ],
                        "iam_instance_profile": (
                            inst.get("IamInstanceProfile", {}).get("Arn")
                        ),
                        "monitoring_state": inst.get("Monitoring", {}).get("State"),
                        "ebs_optimized": inst.get("EbsOptimized"),
                        "source_dest_check": inst.get("SourceDestCheck"),
                    }

                    resources.append(
                        AWSResource(
                            service=self.SERVICE,
                            resource_type="instance",
                            arn=arn,
                            resource_id=instance_id,
                            name=name,
                            tags=tags,
                            region=self._region,
                            account_id=self._account_id,
                            attributes={k: v for k, v in attributes.items() if v is not None},
                            discovery_timestamp=now,
                        )
                    )

        logger.info(
            "EC2 instances collected",
            extra={"region": self._region, "count": len(resources)},
        )
        return resources
