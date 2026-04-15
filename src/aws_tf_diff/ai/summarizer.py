"""
AI-assisted summary and recommendations generator.

SECURITY CONTRACT:
  - This module receives only the ComparisonReport.  It NEVER receives raw
    Terraform state, raw AWS API responses, or any data that has not already
    been processed by the redactor.
  - The payload sent to the Anthropic API contains:
      * Resource types and IDs (public, non-sensitive)
      * Match type and confidence scores
      * Attribute names with their drift values (already redacted)
    It does NOT contain:
      * Passwords, secrets, tokens, private keys
      * Raw attribute dicts from state
  - Payload is serialised, size is logged to the audit log before sending.
  - If AI is disabled in config, this module returns a static placeholder.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Optional

import anthropic

from aws_tf_diff.config import AppConfig
from aws_tf_diff.models.comparison import (
    ComparisonReport,
    ComparisonResult,
    MatchType,
    MismatchSeverity,
)
from aws_tf_diff.security.audit_log import AuditLogger

logger = logging.getLogger(__name__)

# Maximum number of drift items / unmatched items to include in the AI payload.
# Keeps prompt size bounded for large accounts.
_MAX_DRIFT_ITEMS    = 30
_MAX_UNMATCHED_EACH = 50


@dataclass
class AISummaryResult:
    """Structured output from the AI summarizer."""
    executive_summary: str
    key_findings: list[str]
    probable_causes: list[str]
    recommended_actions: list[str]
    risk_assessment: str
    raw_model_response: str   # for debugging / audit trail


_UNAVAILABLE = AISummaryResult(
    executive_summary="AI summary not available.",
    key_findings=[],
    probable_causes=[],
    recommended_actions=["Enable AI summary by setting ai.enabled: true in config."],
    risk_assessment="N/A",
    raw_model_response="",
)

_ERROR_TEMPLATE = AISummaryResult(
    executive_summary="AI summary failed.  Review comparison_report.json for full details.",
    key_findings=[],
    probable_causes=[],
    recommended_actions=["Review the audit log for the AI call error.", "Re-run with --no-ai if blocked."],
    risk_assessment="Unknown — AI call failed",
    raw_model_response="",
)


class AISummarizer:
    """
    Sends a structured, sanitized summary of comparison results to Claude
    and returns human-readable findings and recommendations.
    """

    def __init__(self, config: AppConfig, audit_logger: AuditLogger) -> None:
        self._config = config
        self._audit = audit_logger

    def summarize(self, report: ComparisonReport) -> AISummaryResult:
        """
        Generate an AI-assisted summary of the comparison report.

        Returns:
            AISummaryResult — always returns a result even if AI fails/is disabled.
        """
        ai_cfg = self._config.ai

        if not ai_cfg.enabled:
            logger.info("AI summary disabled; skipping.")
            self._audit.ai_skipped(reason="ai.enabled=false in config")
            return _UNAVAILABLE

        if not ai_cfg.api_key:
            logger.warning("AI enabled but ANTHROPIC_API_KEY not set; skipping AI summary.")
            self._audit.ai_skipped(reason="ANTHROPIC_API_KEY not configured")
            return _UNAVAILABLE

        try:
            payload = self._build_payload(report)
            return self._call_api(payload)
        except Exception as exc:
            logger.error("AI summary failed: %s", exc)
            self._audit.ai_call_failed(model=ai_cfg.model, error=str(exc))
            result = _ERROR_TEMPLATE
            result.raw_model_response = str(exc)
            return result

    # ------------------------------------------------------------------
    # Payload construction
    # ------------------------------------------------------------------

    def _build_payload(self, report: ComparisonReport) -> str:
        """
        Build a sanitized, structured JSON payload for the AI prompt.

        The payload intentionally limits what is sent:
          - Summary statistics
          - Up to N drift items (type, region, identifier, which attributes changed)
          - Up to N AWS-only resources (type, region, name/id)
          - Up to N TF-only resources (type, address)
          - High-level metadata

        Attribute *values* from drift mismatches are included because they
        have already been redacted by the time they reach this stage.
        """
        stats = report.summary_stats

        drift_items: list[ComparisonResult] = []
        aws_only: list[ComparisonResult] = []
        tf_only: list[ComparisonResult] = []

        for r in report.results:
            if r.match_type == MatchType.PROBABLE_DRIFT:
                drift_items.append(r)
            elif r.match_type == MatchType.AWS_ONLY:
                aws_only.append(r)
            elif r.match_type == MatchType.TERRAFORM_ONLY:
                tf_only.append(r)

        payload: dict[str, Any] = {
            "summary_statistics": {
                "aws_resources_total": stats.total_aws_resources,
                "terraform_resources_total": stats.total_terraform_resources,
                "matched_clean": stats.matched,
                "probable_drift": stats.probable_drift,
                "aws_only_unmanaged": stats.aws_only,
                "terraform_only_phantom": stats.terraform_only,
                "partial_matches": stats.partial_match,
                "critical_findings": stats.critical_findings,
            },
            "scanned_regions": report.scanned_regions,
            "supported_services": report.supported_services,
            "drift_details": [
                self._serialise_drift(r) for r in drift_items[:_MAX_DRIFT_ITEMS]
            ],
            "aws_only_resources": [
                self._serialise_aws_only(r) for r in aws_only[:_MAX_UNMATCHED_EACH]
            ],
            "terraform_only_resources": [
                self._serialise_tf_only(r) for r in tf_only[:_MAX_UNMATCHED_EACH]
            ],
            "truncation_note": (
                f"Lists capped at {_MAX_DRIFT_ITEMS} drift / {_MAX_UNMATCHED_EACH} per unmatched side."
                if (len(drift_items) > _MAX_DRIFT_ITEMS or len(aws_only) > _MAX_UNMATCHED_EACH
                    or len(tf_only) > _MAX_UNMATCHED_EACH)
                else None
            ),
        }

        return json.dumps(payload, indent=2, default=str)

    @staticmethod
    def _serialise_drift(r: ComparisonResult) -> dict[str, Any]:
        aws = r.aws_resource
        tf = r.terraform_resource
        return {
            "terraform_address": tf.terraform_address if tf else None,
            "aws_resource_id": aws.resource_id if aws else None,
            "aws_resource_type": f"{aws.service}/{aws.resource_type}" if aws else None,
            "region": aws.region if aws else None,
            "confidence": r.confidence_score,
            "mismatches": [
                {
                    "attribute": m.attribute,
                    "aws_value": m.aws_value,
                    "terraform_value": m.terraform_value,
                    "severity": m.severity.value,
                }
                for m in r.mismatch_details
                if m.severity in (MismatchSeverity.WARNING, MismatchSeverity.CRITICAL)
            ],
        }

    @staticmethod
    def _serialise_aws_only(r: ComparisonResult) -> dict[str, Any]:
        aws = r.aws_resource
        if not aws:
            return {}
        return {
            "resource_type": f"{aws.service}/{aws.resource_type}",
            "resource_id": aws.resource_id,
            "name": aws.name,
            "region": aws.region,
            "arn": aws.arn,
        }

    @staticmethod
    def _serialise_tf_only(r: ComparisonResult) -> dict[str, Any]:
        tf = r.terraform_resource
        if not tf:
            return {}
        return {
            "terraform_address": tf.terraform_address,
            "resource_type": tf.terraform_type,
            "aws_id": tf.aws_id,
        }

    # ------------------------------------------------------------------
    # API call
    # ------------------------------------------------------------------

    def _call_api(self, payload_json: str) -> AISummaryResult:
        ai_cfg = self._config.ai

        system_prompt = (
            "You are a senior cloud infrastructure engineer specializing in AWS and Terraform.\n"
            "You have been given a structured JSON report comparing live AWS infrastructure "
            "against Terraform state files.\n\n"
            "Your task:\n"
            "1. Write a clear executive summary of the infrastructure compliance state.\n"
            "2. List the most important findings (prioritize critical and warning-severity items).\n"
            "3. Identify likely root causes for drift and unmanaged resources.\n"
            "4. Provide concrete, prioritized remediation actions.\n"
            "5. Give a risk assessment (Low / Medium / High / Critical).\n\n"
            "Format your response as JSON with these exact keys:\n"
            "  executive_summary (string)\n"
            "  key_findings (array of strings)\n"
            "  probable_causes (array of strings)\n"
            "  recommended_actions (array of strings, ordered by priority)\n"
            "  risk_assessment (string: Low | Medium | High | Critical)\n\n"
            "Be specific and actionable.  Do not invent resource details not present in the data."
        )

        user_message = (
            "Here is the infrastructure comparison report. "
            "Analyse it and respond in the requested JSON format.\n\n"
            f"```json\n{payload_json}\n```"
        )

        payload_bytes = len(payload_json.encode("utf-8"))
        token_estimate = payload_bytes // 4  # rough estimate

        self._audit.ai_call_made(
            model=ai_cfg.model,
            payload_bytes=payload_bytes,
            prompt_token_estimate=token_estimate,
        )
        logger.info(
            "Calling AI API",
            extra={"model": ai_cfg.model, "payload_bytes": payload_bytes},
        )

        client = anthropic.Anthropic(api_key=ai_cfg.api_key)
        response = client.messages.create(
            model=ai_cfg.model,
            max_tokens=ai_cfg.max_tokens,
            system=system_prompt,
            messages=[{"role": "user", "content": user_message}],
            timeout=ai_cfg.timeout_seconds,
        )

        raw_text = response.content[0].text if response.content else ""
        output_tokens = response.usage.output_tokens if response.usage else 0

        self._audit.ai_call_completed(model=ai_cfg.model, output_tokens=output_tokens)
        logger.info("AI response received", extra={"output_tokens": output_tokens})

        return self._parse_ai_response(raw_text)

    @staticmethod
    def _parse_ai_response(raw_text: str) -> AISummaryResult:
        """Parse the model's JSON response into an AISummaryResult."""
        # Strip markdown code fences if present
        text = raw_text.strip()
        if text.startswith("```"):
            lines = text.split("\n")
            # Remove first and last lines (``` fences)
            text = "\n".join(lines[1:-1] if lines[-1].strip() == "```" else lines[1:])

        try:
            data = json.loads(text)
            return AISummaryResult(
                executive_summary=data.get("executive_summary", ""),
                key_findings=data.get("key_findings", []),
                probable_causes=data.get("probable_causes", []),
                recommended_actions=data.get("recommended_actions", []),
                risk_assessment=data.get("risk_assessment", "Unknown"),
                raw_model_response=raw_text,
            )
        except json.JSONDecodeError:
            # Fall back to treating entire response as executive summary
            logger.warning("AI response was not valid JSON; using raw text as summary.")
            return AISummaryResult(
                executive_summary=raw_text,
                key_findings=[],
                probable_causes=[],
                recommended_actions=[],
                risk_assessment="Unknown",
                raw_model_response=raw_text,
            )
