"""
Structured audit logger.

Records security-relevant events to a dedicated audit log file that is separate
from the application log stream.  The audit log captures:

  - Scan start / end, execution ID, regions, services scanned
  - Source files accessed (S3 URIs)
  - Whether AI was used and what model
  - Payload sizes sent to AI (never raw content)
  - Any redaction actions taken (counts, not values)

IMPORTANT:
  - Raw attribute values are NEVER written to the audit log.
  - Credentials, ARNs used for role assumption are logged at INFO; actual keys
    are never logged.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional


class AuditLogger:
    """
    Append-only audit logger writing JSON-lines to a file and optionally
    to a Python logging handler.

    Instantiate once per execution and pass into each pipeline stage.
    """

    def __init__(self, log_file: Path, execution_id: str) -> None:
        self._execution_id = execution_id
        self._log_file = log_file
        log_file.parent.mkdir(parents=True, exist_ok=True)
        self._fh = log_file.open("a", encoding="utf-8")

        # Mirror to Python logging for console visibility in debug mode.
        self._logger = logging.getLogger("aws_tf_diff.audit")

    # ------------------------------------------------------------------
    # Public event methods
    # ------------------------------------------------------------------

    def scan_started(
        self,
        *,
        regions: list[str],
        services: list[str],
        tf_state_location: str,
        ai_enabled: bool,
        ai_model: Optional[str],
        redaction_enabled: bool,
    ) -> None:
        self._write(
            "SCAN_STARTED",
            regions=regions,
            services=services,
            tf_state_location=tf_state_location,
            ai_enabled=ai_enabled,
            ai_model=ai_model if ai_enabled else None,
            redaction_enabled=redaction_enabled,
        )

    def scan_completed(
        self,
        *,
        duration_seconds: float,
        aws_resource_count: int,
        tf_resource_count: int,
        matched_count: int,
        aws_only_count: int,
        tf_only_count: int,
    ) -> None:
        self._write(
            "SCAN_COMPLETED",
            duration_seconds=round(duration_seconds, 2),
            aws_resource_count=aws_resource_count,
            tf_resource_count=tf_resource_count,
            matched_count=matched_count,
            aws_only_count=aws_only_count,
            tf_only_count=tf_only_count,
        )

    def scan_failed(self, *, error: str) -> None:
        self._write("SCAN_FAILED", error=error)

    def source_accessed(self, *, source_type: str, location: str) -> None:
        """Log access to an external data source (S3, AWS API endpoint, etc.)."""
        self._write("SOURCE_ACCESSED", source_type=source_type, location=location)

    def redaction_applied(self, *, resource_type: str, keys_redacted: int) -> None:
        """Log that redaction was applied; records counts, never values."""
        self._write(
            "REDACTION_APPLIED",
            resource_type=resource_type,
            keys_redacted=keys_redacted,
        )

    def ai_call_made(
        self,
        *,
        model: str,
        payload_bytes: int,
        prompt_token_estimate: int,
    ) -> None:
        """
        Log an AI API call.  Records payload *size* and model, never content.
        """
        self._write(
            "AI_CALL_MADE",
            model=model,
            payload_bytes=payload_bytes,
            prompt_token_estimate=prompt_token_estimate,
        )

    def ai_call_completed(self, *, model: str, output_tokens: int) -> None:
        self._write("AI_CALL_COMPLETED", model=model, output_tokens=output_tokens)

    def ai_call_failed(self, *, model: str, error: str) -> None:
        self._write("AI_CALL_FAILED", model=model, error=error)

    def ai_skipped(self, *, reason: str) -> None:
        self._write("AI_SKIPPED", reason=reason)

    def discovery_error(self, *, service: str, region: str, error: str) -> None:
        """Non-fatal discovery error (a service/region was skipped)."""
        self._write("DISCOVERY_ERROR", service=service, region=region, error=error)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _write(self, event_type: str, **kwargs: Any) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "execution_id": self._execution_id,
            "event": event_type,
            **kwargs,
        }
        line = json.dumps(record, default=str)
        self._fh.write(line + "\n")
        self._fh.flush()
        self._logger.info("AUDIT: %s", line)

    def close(self) -> None:
        self._fh.close()

    def __enter__(self) -> "AuditLogger":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
