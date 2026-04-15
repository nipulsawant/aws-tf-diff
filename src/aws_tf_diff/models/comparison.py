"""
Pydantic models for the deterministic comparison engine output.

The ComparisonReport is the central artifact of the tool — it records every
match decision, confidence score, matching reason, and mismatch detail.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

from aws_tf_diff.models.aws_resource import AWSResource
from aws_tf_diff.models.terraform_resource import TerraformResource


class MatchType(str, Enum):
    """Classification of each comparison result."""

    MATCHED = "matched"
    """Confident match; attributes agree within tolerance."""

    AWS_ONLY = "aws_only"
    """Resource exists in AWS but not in Terraform state (unmanaged / orphan)."""

    TERRAFORM_ONLY = "terraform_only"
    """Resource is in Terraform state but not found in AWS (phantom / destroyed)."""

    PROBABLE_DRIFT = "probable_drift"
    """Resources were confidently matched but attributes differ (configuration drift)."""

    PARTIAL_MATCH = "partial_match"
    """Moderate-confidence match; some signals align but not all."""

    LOW_CONFIDENCE_MATCH = "low_confidence_match"
    """Weak signals only; manual review recommended."""


class MismatchSeverity(str, Enum):
    INFO = "info"         # Tag differences, description changes
    WARNING = "warning"   # Configuration changes (instance_type, runtime, …)
    CRITICAL = "critical" # Security-affecting changes (SG rules, IAM policies, public access)


class MismatchDetail(BaseModel):
    """A single attribute-level difference between the AWS and Terraform values."""

    attribute: str = Field(description="Attribute path, e.g. 'instance_type' or 'tags.Env'.")
    aws_value: Any = Field(description="Value as observed in AWS.")
    terraform_value: Any = Field(description="Value as recorded in Terraform state.")
    severity: MismatchSeverity = Field(default=MismatchSeverity.WARNING)
    notes: Optional[str] = Field(
        default=None,
        description="Human-readable context, e.g. 'Instance type was scaled up outside Terraform.'",
    )


class MatchingReason(str, Enum):
    """Canonical reasons used by the matching engine."""

    ARN_EXACT = "arn_exact_match"
    RESOURCE_ID_EXACT = "resource_id_exact_match"
    NAME_AND_TYPE = "name_and_type_match"
    TAG_AND_TYPE = "tag_subset_and_type_match"
    PARTIAL_ATTRIBUTE = "partial_attribute_match"
    NO_AWS_MATCH = "no_aws_match_found"
    NO_TF_MATCH = "no_terraform_match_found"


class ComparisonResult(BaseModel):
    """
    The result of comparing one AWS resource against Terraform state,
    or flagging an unmatched resource on either side.
    """

    match_type: MatchType
    confidence_score: float = Field(
        ge=0.0, le=1.0,
        description=(
            "Confidence that the pairing is correct (1.0 = certain ARN match, "
            "0.0 = no signal). For AWS_ONLY / TERRAFORM_ONLY always 1.0."
        ),
    )
    matching_reasons: list[str] = Field(
        default_factory=list,
        description="Ordered list of signals that contributed to the match decision.",
    )

    # One or both sides may be None:
    #   aws_only   → terraform_resource is None
    #   tf_only    → aws_resource is None
    #   all others → both are populated
    aws_resource: Optional[AWSResource] = None
    terraform_resource: Optional[TerraformResource] = None

    mismatch_details: list[MismatchDetail] = Field(default_factory=list)

    @property
    def has_critical_mismatches(self) -> bool:
        return any(m.severity == MismatchSeverity.CRITICAL for m in self.mismatch_details)

    @property
    def resource_label(self) -> str:
        """Best display label for this result row."""
        if self.aws_resource:
            return self.aws_resource.display_name
        if self.terraform_resource:
            return self.terraform_resource.display_address
        return "<unknown>"

    model_config = {"json_encoders": {datetime: lambda v: v.isoformat()}}


class SummaryStats(BaseModel):
    """Aggregated counts across all comparison results."""

    matched: int = 0
    aws_only: int = 0
    terraform_only: int = 0
    probable_drift: int = 0
    partial_match: int = 0
    low_confidence_match: int = 0

    # Derived
    total_aws_resources: int = 0
    total_terraform_resources: int = 0
    critical_findings: int = 0

    @classmethod
    def from_results(cls, results: list[ComparisonResult]) -> "SummaryStats":
        stats = cls()
        for r in results:
            match r.match_type:
                case MatchType.MATCHED:
                    stats.matched += 1
                case MatchType.AWS_ONLY:
                    stats.aws_only += 1
                case MatchType.TERRAFORM_ONLY:
                    stats.terraform_only += 1
                case MatchType.PROBABLE_DRIFT:
                    stats.probable_drift += 1
                case MatchType.PARTIAL_MATCH:
                    stats.partial_match += 1
                case MatchType.LOW_CONFIDENCE_MATCH:
                    stats.low_confidence_match += 1

            if r.has_critical_mismatches:
                stats.critical_findings += 1

        # Count unique resources on each side
        aws_ids = {r.aws_resource.composite_key for r in results if r.aws_resource}
        tf_addrs = {r.terraform_resource.terraform_address for r in results if r.terraform_resource}
        stats.total_aws_resources = len(aws_ids)
        stats.total_terraform_resources = len(tf_addrs)
        return stats


class ComparisonReport(BaseModel):
    """
    Top-level container written to comparison_report.json.

    This is the authoritative, deterministic output of the comparison engine.
    The AI summarizer receives a sanitized projection of this object — it does
    not modify or add to it.
    """

    schema_version: str = Field(default="1.0")
    execution_id: str
    execution_timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    scanned_regions: list[str]
    supported_services: list[str]
    source_state_location: str
    ai_summary_enabled: bool = Field(default=False)

    summary_stats: SummaryStats = Field(default_factory=SummaryStats)
    results: list[ComparisonResult]

    # Collected during discovery / ingestion — non-fatal issues
    warnings: list[str] = Field(default_factory=list)

    model_config = {"json_encoders": {datetime: lambda v: v.isoformat()}}
