"""
Report generator.

Writes four output files to <output_dir>/<execution_id>/:
  aws_inventory.json       — normalised AWS resource inventory
  terraform_inventory.json — normalised TF resource inventory
  comparison_report.json   — deterministic comparison results
  summary_report.md        — human-readable Markdown report (with AI summary)

Also copies the audit log into the output directory.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from jinja2 import Environment, BaseLoader

from aws_tf_diff.ai.summarizer import AISummaryResult
from aws_tf_diff.models.aws_resource import AWSInventory
from aws_tf_diff.models.comparison import ComparisonReport, MatchType, MismatchSeverity
from aws_tf_diff.models.terraform_resource import TerraformInventory

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Markdown report template
# ---------------------------------------------------------------------------

_SUMMARY_TEMPLATE = """\
# AWS vs Terraform Infrastructure Comparison Report

**Execution ID:** `{{ report.execution_id }}`
**Generated:** {{ report.execution_timestamp.strftime('%Y-%m-%d %H:%M:%S UTC') }}
**State file:** `{{ report.source_state_location }}`
**Scanned regions:** {{ report.scanned_regions | join(', ') }}
**Services:** {{ report.supported_services | join(', ') }}

---

## Executive Summary

{% if ai_summary %}
{{ ai_summary.executive_summary }}

**Risk Assessment:** {{ ai_summary.risk_assessment }}
{% else %}
*AI summary not available.  See comparison_report.json for full details.*
{% endif %}

---

## Statistics

| Metric | Count |
|--------|------:|
| AWS resources discovered | {{ stats.total_aws_resources }} |
| Terraform resources found | {{ stats.total_terraform_resources }} |
| ✅ Matched (clean) | {{ stats.matched }} |
| ⚠️  Probable drift | {{ stats.probable_drift }} |
| 🔴 AWS-only (unmanaged) | {{ stats.aws_only }} |
| 🔵 Terraform-only (phantom) | {{ stats.terraform_only }} |
| 🟡 Partial matches | {{ stats.partial_match }} |
| 🔍 Low-confidence matches | {{ stats.low_confidence_match }} |
| 🚨 Critical findings | {{ stats.critical_findings }} |

---
{% if ai_summary and ai_summary.key_findings %}

## Key Findings

{% for finding in ai_summary.key_findings %}
- {{ finding }}
{% endfor %}
{% endif %}
{% if ai_summary and ai_summary.probable_causes %}

## Probable Causes

{% for cause in ai_summary.probable_causes %}
- {{ cause }}
{% endfor %}
{% endif %}

---

## Probable Drift

{% if drift_results %}
| Resource | Type | Region | Mismatches | Max Severity |
|----------|------|--------|-----------|--------------|
{% for r in drift_results %}
| `{{ r.aws_resource.display_name if r.aws_resource else r.terraform_resource.display_address }}` | {{ r.aws_resource.service + '/' + r.aws_resource.resource_type if r.aws_resource else r.terraform_resource.terraform_type }} | {{ r.aws_resource.region if r.aws_resource else 'N/A' }} | {{ r.mismatch_details | length }} | {{ max_severity(r.mismatch_details) }} |
{% endfor %}

### Drift Details

{% for r in drift_results[:20] %}
#### {{ r.aws_resource.display_name if r.aws_resource else r.terraform_resource.display_address }}

- **TF address:** `{{ r.terraform_resource.terraform_address if r.terraform_resource else 'N/A' }}`
- **AWS ID:** `{{ r.aws_resource.resource_id if r.aws_resource else 'N/A' }}`
- **Confidence:** {{ "%.0f" | format(r.confidence_score * 100) }}%

| Attribute | AWS Value | Terraform Value | Severity |
|-----------|-----------|-----------------|---------|
{% for m in r.mismatch_details %}| `{{ m.attribute }}` | `{{ m.aws_value }}` | `{{ m.terraform_value }}` | {{ m.severity.value }} |
{% endfor %}

{% endfor %}
{% else %}
No drift detected.
{% endif %}

---

## Unmanaged AWS Resources (AWS-Only)

{% if aws_only_results %}
These resources exist in AWS but are **not tracked** in Terraform state.
They may have been created manually or by another automation tool.

| Resource ID | Type | Region | Name |
|-------------|------|--------|------|
{% for r in aws_only_results %}
| `{{ r.aws_resource.resource_id }}` | {{ r.aws_resource.service }}/{{ r.aws_resource.resource_type }} | {{ r.aws_resource.region }} | {{ r.aws_resource.name or '—' }} |
{% endfor %}
{% else %}
No unmanaged AWS resources found.
{% endif %}

---

## Phantom Resources (Terraform-Only)

{% if tf_only_results %}
These resources are recorded in Terraform state but were **not found** in AWS.
They may have been manually deleted or destroyed outside of Terraform.

| Terraform Address | Type | AWS ID |
|-------------------|------|--------|
{% for r in tf_only_results %}
| `{{ r.terraform_resource.terraform_address }}` | {{ r.terraform_resource.terraform_type }} | {{ r.terraform_resource.aws_id or '—' }} |
{% endfor %}
{% else %}
No phantom resources found.
{% endif %}

---
{% if ai_summary and ai_summary.recommended_actions %}

## Recommended Actions

{% for i, action in enumerate(ai_summary.recommended_actions, 1) %}
{{ i }}. {{ action }}
{% endfor %}
{% else %}

## Recommended Actions

1. Review all **AWS-only** resources and determine if they should be imported into Terraform state.
2. Investigate all **Terraform-only** resources — check if they were accidentally destroyed.
3. For each **probable drift** item, run `terraform plan` to confirm and `terraform apply` to reconcile.
4. Tag all unmanaged resources with owner and environment information.
{% endif %}

---

## Limitations

- Supported resource types in this version: {{ report.supported_services | join(', ') }}
- Tag-based matching (Pass 4) requires at least 2 matching tags and may produce false positives.
- Lambda environment variable *values* with sensitive key names are redacted; drift in those values is not detected.
- IAM inline policies and attached managed policies are not compared (only role metadata).
- RDS cluster members, read replicas, and Aurora clusters are not included in this version.

{% if report.warnings %}
## Warnings

{% for w in report.warnings %}
- {{ w }}
{% endfor %}
{% endif %}

---
*Generated by aws-tf-diff v0.1.0 — {{ report.execution_timestamp.strftime('%Y-%m-%d') }}*
"""


class ReportGenerator:
    """Writes all output artefacts for one execution."""

    def __init__(self, output_dir: Path, pretty_json: bool = True) -> None:
        self._output_dir = output_dir
        self._pretty = pretty_json
        output_dir.mkdir(parents=True, exist_ok=True)

        # Jinja2 environment for Markdown rendering
        self._jinja = Environment(loader=BaseLoader())
        self._jinja.globals["max_severity"] = _max_severity_str
        self._jinja.globals["enumerate"] = enumerate

    # ------------------------------------------------------------------
    # Individual writers
    # ------------------------------------------------------------------

    def write_aws_inventory(self, inventory: AWSInventory) -> Path:
        path = self._output_dir / "aws_inventory.json"
        self._write_json(path, inventory.model_dump(mode="json"))
        logger.info("Wrote AWS inventory", extra={"path": str(path), "count": inventory.resource_count})
        return path

    def write_terraform_inventory(self, inventory: TerraformInventory) -> Path:
        path = self._output_dir / "terraform_inventory.json"
        self._write_json(path, inventory.model_dump(mode="json"))
        logger.info("Wrote TF inventory", extra={"path": str(path), "count": inventory.resource_count})
        return path

    def write_comparison_report(self, report: ComparisonReport) -> Path:
        path = self._output_dir / "comparison_report.json"
        self._write_json(path, report.model_dump(mode="json"))
        logger.info("Wrote comparison report", extra={"path": str(path)})
        return path

    def write_summary_report(
        self,
        report: ComparisonReport,
        ai_summary: Optional[AISummaryResult] = None,
    ) -> Path:
        path = self._output_dir / "summary_report.md"
        md = self._render_markdown(report, ai_summary)
        path.write_text(md, encoding="utf-8")
        logger.info("Wrote summary report", extra={"path": str(path)})
        return path

    # ------------------------------------------------------------------
    # Batch writer (convenience)
    # ------------------------------------------------------------------

    def write_all(
        self,
        aws_inventory: AWSInventory,
        tf_inventory: TerraformInventory,
        report: ComparisonReport,
        ai_summary: Optional[AISummaryResult] = None,
    ) -> dict[str, Path]:
        return {
            "aws_inventory": self.write_aws_inventory(aws_inventory),
            "terraform_inventory": self.write_terraform_inventory(tf_inventory),
            "comparison_report": self.write_comparison_report(report),
            "summary_report": self.write_summary_report(report, ai_summary),
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _write_json(self, path: Path, data: Any) -> None:
        indent = 2 if self._pretty else None
        with path.open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=indent, default=str, ensure_ascii=False)

    def _render_markdown(
        self,
        report: ComparisonReport,
        ai_summary: Optional[AISummaryResult],
    ) -> str:
        stats = report.summary_stats

        drift_results = [r for r in report.results if r.match_type == MatchType.PROBABLE_DRIFT]
        aws_only_results = [r for r in report.results if r.match_type == MatchType.AWS_ONLY]
        tf_only_results = [r for r in report.results if r.match_type == MatchType.TERRAFORM_ONLY]

        template = self._jinja.from_string(_SUMMARY_TEMPLATE)
        return template.render(
            report=report,
            stats=stats,
            ai_summary=ai_summary,
            drift_results=drift_results,
            aws_only_results=aws_only_results,
            tf_only_results=tf_only_results,
        )


# ---------------------------------------------------------------------------
# Template helper
# ---------------------------------------------------------------------------

def _max_severity_str(mismatches: list[Any]) -> str:
    """Return the highest severity label from a list of MismatchDetail."""
    if not mismatches:
        return "info"
    order = {MismatchSeverity.CRITICAL: 3, MismatchSeverity.WARNING: 2, MismatchSeverity.INFO: 1}
    top = max(mismatches, key=lambda m: order.get(m.severity, 0))
    return top.severity.value
