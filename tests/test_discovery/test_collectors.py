"""
Unit tests for AWS resource collectors using moto (in-memory AWS mock).

Tests verify that each collector:
  - Returns AWSResource objects with correct fields
  - Handles empty results gracefully
  - Applies the correct service / resource_type labels
"""
from __future__ import annotations

import boto3
import pytest

try:
    from moto import mock_ec2, mock_iam, mock_s3, mock_rds, mock_lambda, mock_elbv2
    MOTO_AVAILABLE = True
except ImportError:
    MOTO_AVAILABLE = False
    # Define dummy decorators so the file can be parsed even without moto
    def mock_ec2(f):   return f
    def mock_iam(f):   return f
    def mock_s3(f):    return f
    def mock_rds(f):   return f
    def mock_lambda(f): return f
    def mock_elbv2(f): return f

from aws_tf_diff.discovery.collectors.ec2 import EC2Collector
from aws_tf_diff.discovery.collectors.iam import IAMCollector
from aws_tf_diff.discovery.collectors.s3 import S3Collector
from aws_tf_diff.discovery.collectors.vpc import VPCCollector

REGION = "us-east-1"
ACCOUNT = "123456789012"

pytestmark = pytest.mark.skipif(not MOTO_AVAILABLE, reason="moto not installed")


# ---------------------------------------------------------------------------
# EC2 instances
# ---------------------------------------------------------------------------

@mock_ec2
def test_ec2_collector_finds_instance() -> None:
    session = boto3.Session(region_name=REGION)
    ec2 = session.client("ec2", region_name=REGION)

    # Create a VPC + subnet first (required for launching an instance)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")
    subnet = ec2.create_subnet(
        VpcId=vpc["Vpc"]["VpcId"], CidrBlock="10.0.1.0/24"
    )
    ec2.run_instances(
        ImageId="ami-12345678",
        MinCount=1, MaxCount=1,
        InstanceType="t3.micro",
        SubnetId=subnet["Subnet"]["SubnetId"],
        TagSpecifications=[{
            "ResourceType": "instance",
            "Tags": [{"Key": "Name", "Value": "test-instance"}],
        }],
    )

    collector = EC2Collector(session, REGION, ACCOUNT)
    resources = collector.collect()

    assert len(resources) >= 1
    r = resources[0]
    assert r.service == "ec2"
    assert r.resource_type == "instance"
    assert r.resource_id.startswith("i-")
    assert r.region == REGION
    assert r.account_id == ACCOUNT
    assert r.attributes.get("instance_type") == "t3.micro"


@mock_ec2
def test_ec2_collector_empty_region() -> None:
    session = boto3.Session(region_name=REGION)
    collector = EC2Collector(session, REGION, ACCOUNT)
    resources = collector.collect()
    assert resources == []


# ---------------------------------------------------------------------------
# VPC resources
# ---------------------------------------------------------------------------

@mock_ec2
def test_vpc_collector_finds_vpc() -> None:
    session = boto3.Session(region_name=REGION)
    ec2 = session.client("ec2", region_name=REGION)
    ec2.create_vpc(
        CidrBlock="10.1.0.0/16",
        TagSpecifications=[{
            "ResourceType": "vpc",
            "Tags": [{"Key": "Name", "Value": "test-vpc"}],
        }],
    )

    collector = VPCCollector(session, REGION, ACCOUNT)
    resources = collector.collect()

    vpcs = [r for r in resources if r.resource_type == "vpc"]
    # moto creates a default VPC; we should find at least our test VPC
    assert any(r.attributes.get("cidr_block") == "10.1.0.0/16" for r in vpcs)


@mock_ec2
def test_vpc_collector_finds_subnet() -> None:
    session = boto3.Session(region_name=REGION)
    ec2 = session.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.2.0.0/16")
    ec2.create_subnet(
        VpcId=vpc["Vpc"]["VpcId"],
        CidrBlock="10.2.1.0/24",
        AvailabilityZone=f"{REGION}a",
    )

    collector = VPCCollector(session, REGION, ACCOUNT)
    resources = collector.collect()

    subnets = [r for r in resources if r.resource_type == "subnet"]
    assert any(r.attributes.get("cidr_block") == "10.2.1.0/24" for r in subnets)


@mock_ec2
def test_vpc_collector_finds_security_group() -> None:
    session = boto3.Session(region_name=REGION)
    ec2 = session.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.3.0.0/16")
    ec2.create_security_group(
        GroupName="test-sg",
        Description="Test security group",
        VpcId=vpc["Vpc"]["VpcId"],
    )

    collector = VPCCollector(session, REGION, ACCOUNT)
    resources = collector.collect()

    sgs = [r for r in resources if r.resource_type == "security-group"]
    assert any(r.name == "test-sg" for r in sgs)


# ---------------------------------------------------------------------------
# IAM roles
# ---------------------------------------------------------------------------

@mock_iam
def test_iam_collector_finds_role() -> None:
    session = boto3.Session(region_name=REGION)
    iam = session.client("iam", region_name=REGION)
    iam.create_role(
        RoleName="test-lambda-role",
        AssumeRolePolicyDocument='{"Version":"2012-10-17","Statement":[]}',
        Path="/",
        MaxSessionDuration=3600,
    )

    collector = IAMCollector(session, REGION, ACCOUNT)
    resources = collector.collect()

    assert any(r.resource_id == "test-lambda-role" for r in resources)
    role = next(r for r in resources if r.resource_id == "test-lambda-role")
    assert role.service == "iam"
    assert role.resource_type == "role"
    assert role.region == "global"
    assert role.attributes.get("path") == "/"
    assert role.attributes.get("max_session_duration") == 3600


@mock_iam
def test_iam_collector_no_roles() -> None:
    session = boto3.Session(region_name=REGION)
    collector = IAMCollector(session, REGION, ACCOUNT)
    resources = collector.collect()
    assert isinstance(resources, list)


# ---------------------------------------------------------------------------
# S3 buckets
# ---------------------------------------------------------------------------

@mock_s3
def test_s3_collector_finds_bucket() -> None:
    session = boto3.Session(region_name=REGION)
    s3 = session.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="my-test-bucket")

    collector = S3Collector(session, REGION, ACCOUNT)
    resources = collector.collect()

    assert any(r.resource_id == "my-test-bucket" for r in resources)
    bucket = next(r for r in resources if r.resource_id == "my-test-bucket")
    assert bucket.service == "s3"
    assert bucket.resource_type == "bucket"
    assert bucket.arn == "arn:aws:s3:::my-test-bucket"


@mock_s3
def test_s3_collector_empty() -> None:
    session = boto3.Session(region_name=REGION)
    collector = S3Collector(session, REGION, ACCOUNT)
    resources = collector.collect()
    assert resources == []
