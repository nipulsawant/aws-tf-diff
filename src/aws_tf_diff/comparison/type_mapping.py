"""
Mappings between Terraform resource types and AWS service/resource_type pairs.

These mappings are used by the comparison engine to:
  1. Find candidate AWS resources for a given TF resource type.
  2. Determine which attributes to compare for drift detection.
"""
from __future__ import annotations

from typing import Optional


# ---------------------------------------------------------------------------
# Terraform type → (aws_service, aws_resource_type)
# ---------------------------------------------------------------------------

TF_TO_AWS_TYPE: dict[str, tuple[str, str]] = {
    # EC2 instances
    "aws_instance":              ("ec2",   "instance"),
    # VPC / networking
    "aws_vpc":                   ("ec2",   "vpc"),
    "aws_subnet":                ("ec2",   "subnet"),
    "aws_route_table":           ("ec2",   "route-table"),
    "aws_internet_gateway":      ("ec2",   "internet-gateway"),
    "aws_nat_gateway":           ("ec2",   "natgateway"),
    "aws_security_group":        ("ec2",   "security-group"),
    "aws_network_acl":           ("ec2",   "network-acl"),
    "aws_vpc_endpoint":          ("ec2",   "vpc-endpoint"),
    "aws_eip":                   ("ec2",   "elastic-ip"),
    "aws_ebs_volume":            ("ec2",   "volume"),
    "aws_key_pair":              ("ec2",   "key-pair"),
    # IAM
    "aws_iam_role":              ("iam",   "role"),
    "aws_iam_user":              ("iam",   "user"),
    "aws_iam_group":             ("iam",   "group"),
    "aws_iam_policy":            ("iam",   "policy"),
    # S3
    "aws_s3_bucket":             ("s3",    "bucket"),
    # RDS
    "aws_db_instance":           ("rds",   "db"),
    "aws_rds_cluster":           ("rds",   "cluster"),
    # Lambda
    "aws_lambda_function":       ("lambda", "function"),
    # Load balancers
    "aws_lb":                    ("elbv2", "loadbalancer"),
    "aws_alb":                   ("elbv2", "loadbalancer"),
    "aws_elb":                   ("elb",   "loadbalancer"),
}


def get_aws_type(tf_type: str) -> Optional[tuple[str, str]]:
    """
    Return (service, resource_type) for a given Terraform resource type.

    Returns None for unknown/unsupported types.
    """
    return TF_TO_AWS_TYPE.get(tf_type)


# ---------------------------------------------------------------------------
# Attributes to compare for drift detection, keyed by TF resource type.
#
# For each attribute tuple: (tf_key, aws_key, severity)
#   - tf_key:   attribute path in TerraformResource.attributes
#   - aws_key:  attribute path in AWSResource.attributes
#   - severity: "info" | "warning" | "critical"
#
# Keep this list conservative — only compare attributes that are:
#   1. Deterministic (not ephemeral / auto-assigned values)
#   2. Observable in both the AWS API response and TF state
# ---------------------------------------------------------------------------

DriftCheckSpec = list[tuple[str, str, str]]  # (tf_key, aws_key, severity)

DRIFT_CHECK_ATTRIBUTES: dict[str, DriftCheckSpec] = {
    "aws_instance": [
        ("instance_type",       "instance_type",    "warning"),
        ("ami",                 "ami_id",            "warning"),
        ("key_name",            "key_name",          "warning"),
        ("subnet_id",           "subnet_id",         "info"),
        ("ebs_optimized",       "ebs_optimized",     "info"),
        ("monitoring",          "monitoring_state",  "info"),
        ("source_dest_check",   "source_dest_check", "warning"),
    ],
    "aws_vpc": [
        ("cidr_block",                   "cidr_block",       "critical"),
        ("enable_dns_support",           None,               "warning"),   # AWS key varies
        ("enable_dns_hostnames",         None,               "warning"),
        ("instance_tenancy",             "instance_tenancy", "warning"),
    ],
    "aws_subnet": [
        ("cidr_block",               "cidr_block",               "critical"),
        ("availability_zone",        "availability_zone",         "info"),
        ("map_public_ip_on_launch",  "map_public_ip_on_launch",  "warning"),
    ],
    "aws_security_group": [
        ("vpc_id",      "vpc_id",       "critical"),
        ("description", "description",  "info"),
    ],
    "aws_iam_role": [
        ("path",                 "path",                 "info"),
        ("max_session_duration", "max_session_duration", "warning"),
        ("description",          "description",          "info"),
    ],
    "aws_db_instance": [
        ("engine",                    "engine",              "critical"),
        ("engine_version",            "engine_version",      "warning"),
        ("instance_class",            "instance_class",      "warning"),
        ("multi_az",                  "multi_az",            "warning"),
        ("publicly_accessible",       "publicly_accessible", "critical"),
        ("storage_encrypted",         "storage_encrypted",   "critical"),
        ("backup_retention_period",   "backup_retention_period", "info"),
        ("deletion_protection",       "deletion_protection", "critical"),
    ],
    "aws_lambda_function": [
        ("runtime",      "runtime",      "warning"),
        ("handler",      "handler",      "warning"),
        ("memory_size",  "memory_size",  "info"),
        ("timeout",      "timeout",      "info"),
        ("description",  "description",  "info"),
    ],
    "aws_lb": [
        ("load_balancer_type", "type",    "critical"),
        ("internal",           "scheme",  "critical"),  # bool → "internal"/"internet-facing"
        ("name",               "name",    "info"),
    ],
    "aws_alb": [
        ("load_balancer_type", "type",    "critical"),
        ("internal",           "scheme",  "critical"),
        ("name",               "name",    "info"),
    ],
    "aws_nat_gateway": [
        ("subnet_id",          "subnet_id",         "warning"),
        ("connectivity_type",  "connectivity_type", "info"),
    ],
}


def get_drift_checks(tf_type: str) -> DriftCheckSpec:
    """Return drift check attribute specs for a given TF resource type."""
    return DRIFT_CHECK_ATTRIBUTES.get(tf_type, [])
