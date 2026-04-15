"""
Sensitive data redactor.

The Redactor walks nested dicts / lists and replaces values that are sensitive
according to two independent signal types:

  1. Key-name matching  — if a key (case-insensitive) is a substring of any
                         configured sensitive_key_patterns, its value is replaced
                         with the redaction_placeholder.

  2. Value-pattern matching — if a string value matches any compiled regex in
                              sensitive_value_patterns, the entire value string is
                              replaced with the placeholder.

Container keys (e.g. "environment" for Lambda env vars) are handled specially:
  - The redactor recurses into the container value and applies key-name rules
    on sub-keys, rather than redacting the entire container.

This design ensures:
  - Secrets never reach stored JSON files.
  - Secrets never reach the AI API.
  - Safe attributes (instance_type, cidr_block, …) are preserved for comparison.
"""
from __future__ import annotations

import re
from copy import deepcopy
from typing import Any

from aws_tf_diff.config import SecurityConfig


class Redactor:
    """
    Stateless redaction engine configured from SecurityConfig.

    Usage:
        redactor = Redactor(config.security)
        clean = redactor.redact(raw_attributes_dict)
    """

    def __init__(self, config: SecurityConfig) -> None:
        self._placeholder = config.redaction_placeholder
        self._enabled = config.redact_attributes

        # Normalise key patterns to lower-case for case-insensitive matching.
        self._key_patterns: list[str] = [p.lower() for p in config.sensitive_key_patterns]
        self._container_keys: set[str] = {k.lower() for k in config.sensitive_container_keys}

        # Pre-compile value regexes for performance.
        self._value_regexes: list[re.Pattern[str]] = [
            re.compile(p, re.IGNORECASE | re.MULTILINE)
            for p in config.sensitive_value_patterns
        ]

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def redact(self, data: Any, *, _depth: int = 0) -> Any:
        """
        Return a deep copy of *data* with sensitive values replaced.

        Args:
            data: Any JSON-serialisable structure (dict, list, str, int, …).

        Returns:
            Sanitised copy of the same type.
        """
        if not self._enabled:
            return data

        if _depth > 20:
            # Guard against pathologically deep structures.
            return self._placeholder

        if isinstance(data, dict):
            return self._redact_dict(data, _depth=_depth)
        if isinstance(data, list):
            return [self.redact(item, _depth=_depth + 1) for item in data]
        if isinstance(data, str):
            return self._redact_string(data)
        # int, float, bool, None — pass through
        return data

    def is_sensitive_key(self, key: str) -> bool:
        """Return True if *key* matches any configured sensitive key pattern."""
        lower = key.lower()
        return any(pattern in lower for pattern in self._key_patterns)

    def is_container_key(self, key: str) -> bool:
        """Return True if *key* is a known sensitive-container key."""
        return key.lower() in self._container_keys

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _redact_dict(self, data: dict[str, Any], *, _depth: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in data.items():
            if self.is_sensitive_key(key):
                # Redact the entire value.
                result[key] = self._placeholder
            elif self.is_container_key(key):
                # Recurse into the container but apply key-pattern rules on sub-keys.
                result[key] = self._redact_container(value, _depth=_depth + 1)
            else:
                result[key] = self.redact(value, _depth=_depth + 1)
        return result

    def _redact_container(self, value: Any, *, _depth: int) -> Any:
        """
        For keys like 'environment' (Lambda env vars dict), we recurse and
        apply key-name rules on each sub-key rather than blanket-redacting.
        """
        if isinstance(value, dict):
            return {
                k: (self._placeholder if self.is_sensitive_key(k) else self.redact(v, _depth=_depth + 1))
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self._redact_container(item, _depth=_depth + 1) for item in value]
        # Scalar container — just redact the string
        if isinstance(value, str):
            return self._redact_string(value)
        return value

    def _redact_string(self, value: str) -> str:
        """Replace any sensitive pattern within a string with the placeholder."""
        for pattern in self._value_regexes:
            if pattern.search(value):
                return self._placeholder
        return value


# ---------------------------------------------------------------------------
# Convenience helpers for AWS-side inventory
# ---------------------------------------------------------------------------

# Lambda environment variables may contain secrets.
# These are the sub-dict structures that boto3 returns.
_LAMBDA_ENV_REDACT_PATH = ("Environment", "Variables")


def redact_lambda_attributes(attributes: dict[str, Any], redactor: Redactor) -> dict[str, Any]:
    """
    Targeted redaction for Lambda function attributes.

    Walks Environment.Variables and redacts values whose key name looks sensitive.
    """
    result = deepcopy(attributes)
    env_block = result.get("Environment")
    if isinstance(env_block, dict):
        variables = env_block.get("Variables", {})
        if isinstance(variables, dict):
            env_block["Variables"] = {
                k: (redactor._placeholder if redactor.is_sensitive_key(k) else v)
                for k, v in variables.items()
            }
    return result
