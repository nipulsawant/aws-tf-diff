"""AWS service collectors."""

from aws_tf_diff.discovery.collectors.ec2 import EC2Collector
from aws_tf_diff.discovery.collectors.elb import ELBCollector
from aws_tf_diff.discovery.collectors.iam import IAMCollector
from aws_tf_diff.discovery.collectors.lambda_ import LambdaCollector
from aws_tf_diff.discovery.collectors.rds import RDSCollector
from aws_tf_diff.discovery.collectors.s3 import S3Collector
from aws_tf_diff.discovery.collectors.vpc import VPCCollector

__all__ = [
    "EC2Collector",
    "VPCCollector",
    "IAMCollector",
    "S3Collector",
    "RDSCollector",
    "LambdaCollector",
    "ELBCollector",
]
