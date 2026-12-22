"""Deep pre-output secret redactor preventing token/cookie/key leaks to AI, logs, or PoC bundles."""

from __future__ import annotations

import re
from typing import Any

_SCRUB_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.DOTALL), "***REDACTED_PRIVATE_KEY***"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b"), "***REDACTED_JWT***"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "***REDACTED_AWS_KEY***"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "***REDACTED_GH_TOKEN***"),
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s\"'\r\n,;]+"), r"\1***REDACTED***"),
    (re.compile(r"(?i)(authorization\s*:\s*basic\s+)[^\s\"'\r\n,;]+"), r"\1***REDACTED***"),
    (re.compile(r"(?i)((?:set-)?cookie\s*:\s*[A-Za-z0-9_.-]+=)[^;\r\n]+"), r"\1***REDACTED***"),
    (re.compile(r"(?i)((?:x-api-key|api-key|x-auth-token)\s*:\s*)[^\s\"'\r\n,;]+"), r"\1***REDACTED***"),
    (re.compile(r"(?i)([?&](?:token|access_token|api_key|apikey|key|secret|password|passwd|sig|session|jwt)=)[^&#\s\"']+"), r"\1***REDACTED***"),
]


def deep_redact_text(text: str) -> str:
    s = text
    for rx, rep in _SCRUB_PATTERNS:
        s = rx.sub(rep, s)
    return s


def deep_redact(value: Any, _depth: int = 0) -> Any:
    if _depth > 8:
        return "***MAX_DEPTH***"
    if isinstance(value, str):
        return deep_redact_text(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            kl = str(k).lower()
            if any(s in kl for s in ("password", "secret", "private_key", "api_key", "access_token", "auth_token")):
                out[k] = "***REDACTED***"
            else:
                out[k] = deep_redact(v, _depth + 1)
        return out
    if isinstance(value, list):
        return [deep_redact(x, _depth + 1) for x in value]
    return value
