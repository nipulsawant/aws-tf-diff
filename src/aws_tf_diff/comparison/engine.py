"""
Deterministic comparison engine.

This is the heart of aws-tf-diff.  It pairs AWS resources with Terraform
resources using a multi-pass, confidence-scored algorithm — no AI involved.

Algorithm overview
------------------
The engine builds indexes of AWS resources keyed by ARN, resource ID,
(service, resource_type, name), and tag subsets.  It then iterates through
all Terraform resources and tries matchers in priority order.  Each resource
can be "claimed" only once.

Pass 1 — ARN exact match          (confidence 1.00)
Pass 2 — Resource ID exact match  (confidence 0.95)
Pass 3 — Name + type match        (confidence 0.80)
Pass 4 — Tag subset + type match  (confidence 0.72)
Remaining AWS resources  → AWS_ONLY
Remaining TF resources   → TERRAFORM_ONLY

After a pair is found, the engine checks for configuration drift by comparing
a declared set of attributes for each resource type.  If significant drift is
detected the match_type is downgraded from MATCHED to PROBABLE_DRIFT.

Confidence thresholds
---------------------
>= 0.90  → MATCHED (or PROBABLE_DRIFT if significant drift)
0.70–0.89 → PARTIAL_MATCH (or PROBABLE_DRIFT if significant drift)
0.50–0.69 → PARTIAL_MATCH
0.30–0.49 → LOW_CONFIDENCE_MATCH
< 0.30   → unmatched
"""
from __future__ import annotations

import logging
from typing import Any, Optional

from aws_tf_diff.comparison.type_mapping import get_aws_type, get_drift_checks
from aws_tf_diff.models.aws_resource import AWSInventory, AWSResource
from aws_tf_diff.models.comparison import (
    ComparisonReport,
    ComparisonResult,
    MatchType,
    MismatchDetail,
    MismatchSeverity,
    SummaryStats,
)
from aws_tf_diff.models.terraform_resource import TerraformInventory, TerraformResource

logger = logging.getLogger(__name__)

# Confidence thresholds for MatchType classification
_THRESHOLD_MATCHED   = 0.90
_THRESHOLD_PARTIAL   = 0.50
_THRESHOLD_LOW_CONF  = 0.30

# A match is "significant drift" if it has >= this many warnings or any critical
_SIGNIFICANT_DRIFT_WARNING_COUNT = 3


class ComparisonEngine:
    """
    Pure-function comparison engine.

    Instantiate once and call compare() for each run.
    """

    def compare(
        self,
        aws_inventory: AWSInventory,
        tf_inventory: TerraformInventory,
    ) -> ComparisonReport:
        """
        Compare all resources in both inventories.

        Args:
            aws_inventory:  Normalised AWS resource inventory.
            tf_inventory:   Normalised Terraform resource inventory.

        Returns:
            ComparisonReport with a result for every resource on both sides.
        """
        logger.info(
            "Starting comparison",
            extra={
                "aws_count": aws_inventory.resource_count,
                "tf_count": tf_inventory.resource_count,
            },
        )

        # Build AWS indexes
        arn_index:  dict[str, AWSResource] = {}  # arn → resource
        id_index:   dict[tuple[str, str, str], AWSResource] = {}  # (svc,type,id) → resource
        name_index: dict[tuple[str, str, str], AWSResource] = {}  # (svc,type,name) → resource
        tag_index:  dict[tuple[str, str], list[AWSResource]] = {}  # (svc,type) → [resources]

        for r in aws_inventory.resources:
            if r.arn:
                arn_index[r.arn] = r
            id_index[(r.service, r.resource_type, r.resource_id)] = r
            if r.name:
                name_index[(r.service, r.resource_type, r.name)] = r
            key = (r.service, r.resource_type)
            tag_index.setdefault(key, []).append(r)

        matched_aws:    set[str] = set()   # resource_id
        matched_tf:     set[str] = set()   # terraform_address
        results:        list[ComparisonResult] = []

        # ---- Multi-pass matching ----

        # Pass 1: ARN exact match
        for tf_res in tf_inventory.resources:
            if tf_arn := tf_res.aws_arn:
                if (aws_res := arn_index.get(tf_arn)) and aws_res.resource_id not in matched_aws:
                    result = self._make_result(
                        aws_res, tf_res,
                        confidence=1.0,
                        reasons=["arn_exact_match"],
                    )
                    results.append(result)
                    matched_aws.add(aws_res.resource_id)
                    matched_tf.add(tf_res.terraform_address)

        # Pass 2: Resource ID exact match (type-scoped)
        for tf_res in tf_inventory.resources:
            if tf_res.terraform_address in matched_tf:
                continue
            aws_type = get_aws_type(tf_res.terraform_type)
            if not aws_type:
                continue
            service, resource_type = aws_type
            tf_id = tf_res.aws_id
            if not tf_id:
                continue
            key = (service, resource_type, tf_id)
            if (aws_res := id_index.get(key)) and aws_res.resource_id not in matched_aws:
                result = self._make_result(
                    aws_res, tf_res,
                    confidence=0.95,
                    reasons=["resource_id_exact_match"],
                )
                results.append(result)
                matched_aws.add(aws_res.resource_id)
                matched_tf.add(tf_res.terraform_address)

        # Pass 3: Name + type match
        for tf_res in tf_inventory.resources:
            if tf_res.terraform_address in matched_tf:
                continue
            aws_type = get_aws_type(tf_res.terraform_type)
            if not aws_type:
                continue
            service, resource_type = aws_type
            tf_name = tf_res.aws_name
            if not tf_name:
                continue
            key = (service, resource_type, tf_name)
            if (aws_res := name_index.get(key)) and aws_res.resource_id not in matched_aws:
                result = self._make_result(
                    aws_res, tf_res,
                    confidence=0.80,
                    reasons=["name_and_type_match"],
                )
                results.append(result)
                matched_aws.add(aws_res.resource_id)
                matched_tf.add(tf_res.terraform_address)

        # Pass 4: Tag subset + type match
        for tf_res in tf_inventory.resources:
            if tf_res.terraform_address in matched_tf:
                continue
            aws_type = get_aws_type(tf_res.terraform_type)
            if not aws_type:
                continue
            service, resource_type = aws_type

            # Extract tags from TF attributes (commonly stored under "tags" key)
            tf_tags = tf_res.attributes.get("tags", {})
            if not isinstance(tf_tags, dict) or len(tf_tags) < 2:
                continue  # Need at least 2 tags for a meaningful tag match

            candidates = tag_index.get((service, resource_type), [])
            best_match, best_overlap = self._best_tag_match(tf_tags, candidates, matched_aws)
            if best_match and best_overlap >= 2:
                confidence = min(0.72, 0.50 + 0.10 * best_overlap)
                result = self._make_result(
                    best_match, tf_res,
                    confidence=confidence,
                    reasons=["tag_subset_and_type_match", f"overlapping_tags:{best_overlap}"],
                )
                results.append(result)
                matched_aws.add(best_match.resource_id)
                matched_tf.add(tf_res.terraform_address)

        # ---- Unmatched resources ----

        for aws_res in aws_inventory.resources:
            if aws_res.resource_id not in matched_aws:
                results.append(ComparisonResult(
                    match_type=MatchType.AWS_ONLY,
                    confidence_score=1.0,
                    matching_reasons=["no_terraform_match_found"],
                    aws_resource=aws_res,
                    terraform_resource=None,
                    mismatch_details=[],
                ))

        for tf_res in tf_inventory.resources:
            if tf_res.terraform_address not in matched_tf:
                # Check if this TF type is in scope; if not, omit from results
                if get_aws_type(tf_res.terraform_type) is None:
                    continue  # silently skip unsupported TF resource types
                results.append(ComparisonResult(
                    match_type=MatchType.TERRAFORM_ONLY,
                    confidence_score=1.0,
                    matching_reasons=["no_aws_match_found"],
                    aws_resource=None,
                    terraform_resource=tf_res,
                    mismatch_details=[],
                ))

        summary = SummaryStats.from_results(results)

        logger.info(
            "Comparison complete",
            extra={
                "matched":    summary.matched,
                "aws_only":   summary.aws_only,
                "tf_only":    summary.terraform_only,
                "drift":      summary.probable_drift,
                "partial":    summary.partial_match,
                "low_conf":   summary.low_confidence_match,
            },
        )

        return ComparisonReport(
            execution_id=aws_inventory.execution_id,
            scanned_regions=aws_inventory.scanned_regions,
            supported_services=aws_inventory.supported_services,
            source_state_location=tf_inventory.source_state_location,
            summary_stats=summary,
            results=results,
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _make_result(
        self,
        aws_res: AWSResource,
        tf_res: TerraformResource,
        confidence: float,
        reasons: list[str],
    ) -> ComparisonResult:
        """
        Build a ComparisonResult for a matched pair.

        Computes drift and adjusts match_type / confidence accordingly.
        """
        mismatches = self._detect_drift(aws_res, tf_res)

        # Downgrade confidence if there are mismatches
        if mismatches:
            warning_count = sum(
                1 for m in mismatches if m.severity == MismatchSeverity.WARNING
            )
            has_critical = any(m.severity == MismatchSeverity.CRITICAL for m in mismatches)
            if has_critical or warning_count >= _SIGNIFICANT_DRIFT_WARNING_COUNT:
                confidence = min(confidence, 0.85)
            else:
                confidence = min(confidence, 0.92)

        match_type = _confidence_to_match_type(confidence, bool(mismatches))

        return ComparisonResult(
            match_type=match_type,
            confidence_score=round(confidence, 4),
            matching_reasons=reasons,
            aws_resource=aws_res,
            terraform_resource=tf_res,
            mismatch_details=mismatches,
        )

    def _detect_drift(
        self,
        aws_res: AWSResource,
        tf_res: TerraformResource,
    ) -> list[MismatchDetail]:
        """
        Compare declared drift-check attributes between the AWS and TF resource.

        Returns a list of MismatchDetail objects (empty = no drift detected).
        """
        checks = get_drift_checks(tf_res.terraform_type)
        mismatches: list[MismatchDetail] = []

        for tf_key, aws_key, severity_str in checks:
            tf_val = _get_nested(tf_res.attributes, tf_key)
            aws_val = _get_nested(aws_res.attributes, aws_key or tf_key)

            # Skip if either side is missing the attribute (e.g. optional attribute)
            if tf_val is None or aws_val is None:
                continue

            # Normalise for comparison
            tf_normalised = _normalise(tf_val)
            aws_normalised = _normalise(aws_val)

            if tf_normalised != aws_normalised:
                severity = MismatchSeverity(severity_str)
                mismatches.append(MismatchDetail(
                    attribute=tf_key,
                    aws_value=aws_val,
                    terraform_value=tf_val,
                    severity=severity,
                ))

        # Tag drift (always info)
        tag_mismatches = self._detect_tag_drift(aws_res, tf_res)
        mismatches.extend(tag_mismatches)

        return mismatches

    def _detect_tag_drift(
        self,
        aws_res: AWSResource,
        tf_res: TerraformResource,
    ) -> list[MismatchDetail]:
        """Compare tags between AWS and Terraform."""
        tf_tags = tf_res.attributes.get("tags", {})
        aws_tags = aws_res.tags

        if not isinstance(tf_tags, dict):
            return []

        mismatches: list[MismatchDetail] = []

        # Check keys present in TF but missing or different in AWS
        for k, tf_val in tf_tags.items():
            aws_val = aws_tags.get(k)
            if aws_val is None:
                mismatches.append(MismatchDetail(
                    attribute=f"tags.{k}",
                    aws_value=None,
                    terraform_value=tf_val,
                    severity=MismatchSeverity.INFO,
                    notes="Tag present in Terraform but missing in AWS",
                ))
            elif str(aws_val) != str(tf_val):
                mismatches.append(MismatchDetail(
                    attribute=f"tags.{k}",
                    aws_value=aws_val,
                    terraform_value=tf_val,
                    severity=MismatchSeverity.INFO,
                ))

        # Tags present in AWS but NOT in TF state (unmanaged tags)
        for k, aws_val in aws_tags.items():
            if k not in tf_tags:
                mismatches.append(MismatchDetail(
                    attribute=f"tags.{k}",
                    aws_value=aws_val,
                    terraform_value=None,
                    severity=MismatchSeverity.INFO,
                    notes="Tag present in AWS but not managed by Terraform",
                ))

        return mismatches

    @staticmethod
    def _best_tag_match(
        tf_tags: dict[str, Any],
        candidates: list[AWSResource],
        already_matched: set[str],
    ) -> tuple[Optional[AWSResource], int]:
        """
        Find the candidate AWS resource whose tags best overlap with tf_tags.

        Returns (best_resource | None, overlap_count).
        """
        best_resource: Optional[AWSResource] = None
        best_count = 0

        for candidate in candidates:
            if candidate.resource_id in already_matched:
                continue
            overlap = sum(
                1 for k, v in tf_tags.items()
                if candidate.tags.get(k) == v
            )
            if overlap > best_count:
                best_count = overlap
                best_resource = candidate

        return best_resource, best_count


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------

def _confidence_to_match_type(confidence: float, has_mismatches: bool) -> MatchType:
    """Map a confidence score to a MatchType, considering drift."""
    if confidence >= _THRESHOLD_MATCHED:
        return MatchType.PROBABLE_DRIFT if has_mismatches else MatchType.MATCHED
    if confidence >= _THRESHOLD_PARTIAL:
        return MatchType.PROBABLE_DRIFT if has_mismatches else MatchType.PARTIAL_MATCH
    if confidence >= _THRESHOLD_LOW_CONF:
        return MatchType.LOW_CONFIDENCE_MATCH
    return MatchType.AWS_ONLY  # shouldn't reach here via normal path


def _get_nested(d: dict[str, Any], key: str | None) -> Any:
    """Get a potentially dotted key from a dict.  Returns None if missing."""
    if key is None:
        return None
    parts = key.split(".")
    current: Any = d
    for part in parts:
        if not isinstance(current, dict):
            return None
        current = current.get(part)
        if current is None:
            return None
    return current


def _normalise(value: Any) -> Any:
    """
    Normalise a value for drift comparison.

    Handles common type coercions:
      - bool vs string ("true"/"false")
      - int vs string
      - list ordering (sorted for comparison)
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false"):
        return value.lower() == "true"
    if isinstance(value, list):
        try:
            return sorted(str(v) for v in value)
        except TypeError:
            return value
    return value
