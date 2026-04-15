"""
Unit tests for the ComparisonEngine.

Tests cover all four matching passes, drift detection, MatchType classification,
confidence scoring, and unmatched resource handling.

No AWS or AI calls are made — everything uses in-memory fixtures.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest

from aws_tf_diff.comparison.engine import ComparisonEngine, _normalise, _get_nested
from aws_tf_diff.models.aws_resource import AWSInventory, AWSResource
from aws_tf_diff.models.comparison import MatchType, MismatchSeverity
from aws_tf_diff.models.terraform_resource import TerraformInventory, TerraformResource


NOW = datetime.now(timezone.utc)
ACCOUNT = "123456789012"


# ---------------------------------------------------------------------------
# Fixtures / builders
# ---------------------------------------------------------------------------

def _aws(
    service: str,
    resource_type: str,
    resource_id: str,
    arn: str | None = None,
    name: str | None = None,
    tags: dict[str, str] | None = None,
    attributes: dict[str, Any] | None = None,
    region: str = "us-east-1",
) -> AWSResource:
    return AWSResource(
        service=service,
        resource_type=resource_type,
        arn=arn,
        resource_id=resource_id,
        name=name,
        tags=tags or {},
        region=region,
        account_id=ACCOUNT,
        attributes=attributes or {},
        discovery_timestamp=NOW,
    )


def _tf(
    tf_type: str,
    resource_name: str,
    aws_ids: dict[str, str] | None = None,
    attributes: dict[str, Any] | None = None,
    module: str = "",
) -> TerraformResource:
    addr = f"{module}.{tf_type}.{resource_name}" if module else f"{tf_type}.{resource_name}"
    return TerraformResource(
        terraform_address=addr,
        terraform_type=tf_type,
        provider="registry.terraform.io/hashicorp/aws",
        module_path=module,
        resource_name=resource_name,
        instance_key=None,
        aws_identifiers=aws_ids or {},
        attributes=attributes or {},
        source_state_location="s3://test/state",
        ingestion_timestamp=NOW,
    )


def _inventory(resources: list[AWSResource], execution_id: str = "test") -> AWSInventory:
    return AWSInventory(
        execution_id=execution_id,
        account_id=ACCOUNT,
        scanned_regions=["us-east-1"],
        supported_services=["ec2", "iam", "s3"],
        resource_count=len(resources),
        resources=resources,
    )


def _tf_inventory(resources: list[TerraformResource], execution_id: str = "test") -> TerraformInventory:
    return TerraformInventory(
        execution_id=execution_id,
        source_state_location="s3://test/state",
        resource_count=len(resources),
        resources=resources,
    )


ENGINE = ComparisonEngine()


# ---------------------------------------------------------------------------
# Pass 1: ARN exact match
# ---------------------------------------------------------------------------

class TestARNMatch:
    def test_arn_exact_match_gives_confidence_1(self) -> None:
        arn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc"
        aws_r = _aws("ec2", "instance", "i-0abc", arn=arn)
        tf_r = _tf("aws_instance", "web", aws_ids={"id": "i-0abc", "arn": arn})

        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))

        assert len(report.results) == 1
        result = report.results[0]
        assert result.match_type in (MatchType.MATCHED, MatchType.PROBABLE_DRIFT)
        assert result.confidence_score == 1.0
        assert "arn_exact_match" in result.matching_reasons

    def test_arn_match_prioritised_over_id(self) -> None:
        """When ARN matches, we should not create a second ID-based result."""
        arn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc"
        aws_r = _aws("ec2", "instance", "i-0abc", arn=arn)
        tf_r = _tf("aws_instance", "web", aws_ids={"id": "i-0abc", "arn": arn})

        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        assert len(report.results) == 1  # only one result, not two


# ---------------------------------------------------------------------------
# Pass 2: Resource ID exact match
# ---------------------------------------------------------------------------

class TestResourceIDMatch:
    def test_id_match_confidence_0_95(self) -> None:
        aws_r = _aws("ec2", "instance", "i-0abc")
        tf_r = _tf("aws_instance", "web", aws_ids={"id": "i-0abc"})

        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        result = report.results[0]
        assert result.confidence_score == pytest.approx(0.95, abs=0.05)
        assert "resource_id_exact_match" in result.matching_reasons

    def test_id_match_requires_same_type(self) -> None:
        """A VPC ID should not match an EC2 instance ID."""
        aws_r = _aws("ec2", "vpc", "vpc-0abc")
        tf_r = _tf("aws_instance", "web", aws_ids={"id": "vpc-0abc"})

        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        # No match on ID (types differ), both should be unmatched
        types = {r.match_type for r in report.results}
        assert MatchType.AWS_ONLY in types
        assert MatchType.TERRAFORM_ONLY in types


# ---------------------------------------------------------------------------
# Pass 3: Name + type match
# ---------------------------------------------------------------------------

class TestNameTypeMatch:
    def test_name_match_confidence_0_80(self) -> None:
        aws_r = _aws("iam", "role", "lambda-exec-role", name="lambda-exec-role")
        tf_r = _tf("aws_iam_role", "lambda_exec", aws_ids={"name": "lambda-exec-role"})

        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        result = report.results[0]
        assert result.confidence_score == pytest.approx(0.80, abs=0.05)
        assert "name_and_type_match" in result.matching_reasons

    def test_name_match_requires_same_type(self) -> None:
        """Same name but different type → no name match."""
        aws_r = _aws("ec2", "instance", "my-thing", name="my-thing")
        tf_r = _tf("aws_vpc", "vpc", aws_ids={"name": "my-thing"})

        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        types = {r.match_type for r in report.results}
        assert MatchType.AWS_ONLY in types


# ---------------------------------------------------------------------------
# Pass 4: Tag subset match
# ---------------------------------------------------------------------------

class TestTagSubsetMatch:
    def test_tag_match_with_2_tags(self) -> None:
        aws_r = _aws(
            "ec2", "instance", "i-0abc",
            tags={"Name": "web", "Env": "prod", "Team": "platform"},
        )
        tf_r = _tf(
            "aws_instance", "web",
            attributes={"tags": {"Name": "web", "Env": "prod"}},
        )

        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        result = report.results[0]
        assert result.match_type in (
            MatchType.MATCHED, MatchType.PROBABLE_DRIFT,
            MatchType.PARTIAL_MATCH, MatchType.LOW_CONFIDENCE_MATCH,
        )
        assert "tag_subset_and_type_match" in result.matching_reasons

    def test_single_tag_not_enough_for_tag_match(self) -> None:
        aws_r = _aws("ec2", "instance", "i-0abc", tags={"Name": "web"})
        tf_r = _tf("aws_instance", "web", attributes={"tags": {"Name": "web"}})

        # With only 1 tag the tag-match pass should not fire; resource stays unmatched
        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        # The resource may or may not match via name match via tags — but tag pass requires 2+
        # Regardless, we should not see a 'tag_subset_and_type_match' reason
        for result in report.results:
            if result.terraform_resource and result.terraform_resource.terraform_type == "aws_instance":
                # If it matched it must be via name pass (name=None here), not tag pass
                assert "tag_subset_and_type_match" not in result.matching_reasons


# ---------------------------------------------------------------------------
# Unmatched resources
# ---------------------------------------------------------------------------

class TestUnmatchedResources:
    def test_aws_only_when_no_tf_match(self) -> None:
        aws_r = _aws("ec2", "instance", "i-0abc")
        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([]))
        assert len(report.results) == 1
        assert report.results[0].match_type == MatchType.AWS_ONLY
        assert report.results[0].aws_resource == aws_r
        assert report.results[0].terraform_resource is None

    def test_terraform_only_when_no_aws_match(self) -> None:
        tf_r = _tf("aws_instance", "web", aws_ids={"id": "i-missing"})
        report = ENGINE.compare(_inventory([]), _tf_inventory([tf_r]))
        assert len(report.results) == 1
        assert report.results[0].match_type == MatchType.TERRAFORM_ONLY

    def test_unsupported_tf_type_excluded_from_results(self) -> None:
        """TF resources with unsupported types (no type mapping) are silently excluded."""
        tf_r = _tf("aws_cloudwatch_metric_alarm", "alarm1", aws_ids={"id": "alarm-1"})
        report = ENGINE.compare(_inventory([]), _tf_inventory([tf_r]))
        # No result since type has no mapping
        assert len(report.results) == 0

    def test_each_resource_claimed_once(self) -> None:
        """A single AWS resource should not be matched to multiple TF resources."""
        arn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc"
        aws_r = _aws("ec2", "instance", "i-0abc", arn=arn, name="web")

        tf_r1 = _tf("aws_instance", "web1", aws_ids={"arn": arn, "id": "i-0abc"})
        tf_r2 = _tf("aws_instance", "web2", aws_ids={"arn": arn, "id": "i-0abc"})

        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r1, tf_r2]))

        # One matched, one terraform-only
        match_types = [r.match_type for r in report.results]
        assert match_types.count(MatchType.MATCHED) + match_types.count(MatchType.PROBABLE_DRIFT) == 1
        assert match_types.count(MatchType.TERRAFORM_ONLY) == 1


# ---------------------------------------------------------------------------
# Drift detection
# ---------------------------------------------------------------------------

class TestDriftDetection:
    def test_instance_type_drift(self) -> None:
        arn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc"
        aws_r = _aws(
            "ec2", "instance", "i-0abc", arn=arn,
            attributes={"instance_type": "t3.large"},
        )
        tf_r = _tf(
            "aws_instance", "web",
            aws_ids={"arn": arn},
            attributes={"instance_type": "t3.medium"},
        )
        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        result = report.results[0]

        assert result.match_type == MatchType.PROBABLE_DRIFT
        mismatches = [m for m in result.mismatch_details if m.attribute == "instance_type"]
        assert len(mismatches) == 1
        assert mismatches[0].aws_value == "t3.large"
        assert mismatches[0].terraform_value == "t3.medium"
        assert mismatches[0].severity == MismatchSeverity.WARNING

    def test_no_drift_when_attributes_match(self) -> None:
        arn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc"
        attrs = {"instance_type": "t3.medium", "ebs_optimized": False}
        aws_r = _aws("ec2", "instance", "i-0abc", arn=arn, attributes=attrs)
        tf_r = _tf("aws_instance", "web", aws_ids={"arn": arn}, attributes=attrs)

        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        result = report.results[0]
        assert result.match_type == MatchType.MATCHED
        attribute_mismatches = [
            m for m in result.mismatch_details
            if not m.attribute.startswith("tags.")
        ]
        assert attribute_mismatches == []

    def test_rds_publicly_accessible_is_critical(self) -> None:
        arn = "arn:aws:rds:us-east-1:123456789012:db:mydb"
        aws_r = _aws(
            "rds", "db", "mydb", arn=arn,
            attributes={"publicly_accessible": True},
        )
        tf_r = _tf(
            "aws_db_instance", "db",
            aws_ids={"arn": arn},
            attributes={"publicly_accessible": False},
        )
        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        result = report.results[0]
        critical = [m for m in result.mismatch_details if m.severity == MismatchSeverity.CRITICAL]
        assert len(critical) >= 1
        assert any(m.attribute == "publicly_accessible" for m in critical)

    def test_tag_drift_detected(self) -> None:
        arn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc"
        aws_r = _aws("ec2", "instance", "i-0abc", arn=arn, tags={"Env": "staging"})
        tf_r = _tf(
            "aws_instance", "web",
            aws_ids={"arn": arn},
            attributes={"tags": {"Env": "prod"}},
        )
        report = ENGINE.compare(_inventory([aws_r]), _tf_inventory([tf_r]))
        result = report.results[0]
        tag_mismatches = [m for m in result.mismatch_details if m.attribute == "tags.Env"]
        assert len(tag_mismatches) == 1
        assert tag_mismatches[0].aws_value == "staging"
        assert tag_mismatches[0].terraform_value == "prod"


# ---------------------------------------------------------------------------
# Summary statistics
# ---------------------------------------------------------------------------

class TestSummaryStats:
    def test_stats_reflect_results(self) -> None:
        arn = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc"
        # 1 matched pair
        aws1 = _aws("ec2", "instance", "i-0abc", arn=arn)
        tf1 = _tf("aws_instance", "web1", aws_ids={"arn": arn})
        # 1 AWS-only
        aws2 = _aws("ec2", "instance", "i-extra")
        # 1 TF-only
        tf2 = _tf("aws_instance", "missing", aws_ids={"id": "i-gone"})

        report = ENGINE.compare(
            _inventory([aws1, aws2]),
            _tf_inventory([tf1, tf2]),
        )
        stats = report.summary_stats
        assert stats.matched >= 1
        assert stats.aws_only >= 1
        assert stats.terraform_only >= 1


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------

class TestNormalise:
    def test_bool_string_equivalence(self) -> None:
        assert _normalise("true") == _normalise(True)
        assert _normalise("false") == _normalise(False)

    def test_list_sorted(self) -> None:
        assert _normalise(["b", "a", "c"]) == _normalise(["c", "a", "b"])

    def test_int_passthrough(self) -> None:
        assert _normalise(42) == 42


class TestGetNested:
    def test_simple_key(self) -> None:
        assert _get_nested({"a": 1}, "a") == 1

    def test_dotted_path(self) -> None:
        assert _get_nested({"a": {"b": {"c": "val"}}}, "a.b.c") == "val"

    def test_missing_key_returns_none(self) -> None:
        assert _get_nested({"a": 1}, "b") is None

    def test_none_key(self) -> None:
        assert _get_nested({"a": 1}, None) is None
