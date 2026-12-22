"""Structured parser for curl HTTP responses (headers, cookies, security headers, body hash)."""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any

REQUIRED_SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)

_VOLATILE_RE_LIST = (
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b"),
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE),
    re.compile(r"\b[0-9a-f]{24,}\b", re.IGNORECASE),
    re.compile(r"\b\d{10,13}\b"),
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return round(-sum((c / n) * math.log2(c / n) for c in freq.values()), 4)


def normalize_body_for_diff(body: str) -> str:
    """Strip volatile timestamps, UUIDs, long hex tokens, and whitespace for stable comparison."""
    s = body.lower()
    for rx in _VOLATILE_RE_LIST:
        s = rx.sub("<v>", s)
    return re.sub(r"\s+", " ", s).strip()


def _parse_cookie(raw_cookie: str) -> dict[str, Any]:
    parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
    name_val = parts[0] if parts else ""
    name = name_val.split("=", 1)[0].strip()
    flags = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else True) for p in parts[1:]}
    return {
        "name": name,
        "httponly": "httponly" in flags,
        "secure": "secure" in flags,
        "samesite": str(flags.get("samesite", "")) if "samesite" in flags else None,
        "path": str(flags.get("path", "/")),
    }


def parse_curl_response(raw: str, elapsed_ms: float | None = None) -> dict[str, Any]:
    normalized = raw.replace("\r\n", "\n")
    # Support redirects by picking the last HTTP/ header block
    blocks = re.split(r"\n\n(?=HTTP/)", normalized)
    last_block = blocks[-1] if blocks else normalized
    if "\n\n" in last_block:
        hdr_text, body = last_block.split("\n\n", 1)
    else:
        hdr_text, body = last_block, ""

    hdr_lines = [ln for ln in hdr_text.splitlines() if ln.strip()]
    http_version = ""
    status_code = 0
    reason = ""
    if hdr_lines and hdr_lines[0].upper().startswith("HTTP/"):
        parts = hdr_lines[0].split(" ", 2)
        http_version = parts[0]
        if len(parts) >= 2 and parts[1].isdigit():
            status_code = int(parts[1])
        if len(parts) >= 3:
            reason = parts[2].strip()

    headers: dict[str, list[str]] = {}
    cookies: list[dict[str, Any]] = []
    for ln in hdr_lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        kl = k.strip().lower()
        vs = v.strip()
        headers.setdefault(kl, []).append(vs)
        if kl == "set-cookie":
            cookies.append(_parse_cookie(vs))

    missing_sec = [h for h in REQUIRED_SECURITY_HEADERS if h not in headers] if status_code > 0 else []
    exposed_tech = {k: headers[k] for k in ("server", "x-powered-by", "x-aspnet-version", "via") if k in headers}
    title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
    norm_body = normalize_body_for_diff(body)

    return {
        "tool": "curl",
        "http_version": http_version,
        "status_code": status_code,
        "reason": reason,
        "headers": headers,
        "cookies": cookies,
        "insecure_cookies": [c for c in cookies if not (c["httponly"] and c["secure"] and c["samesite"])],
        "missing_security_headers": missing_sec,
        "exposed_tech_headers": exposed_tech,
        "title": title_m.group(1).strip() if title_m else "",
        "body_len": len(body),
        "body_sha256": hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest(),
        "normalized_body_sha256": hashlib.sha256(norm_body.encode("utf-8")).hexdigest(),
        "body_entropy": shannon_entropy(body[:8192]),
        "elapsed_ms": round(float(elapsed_ms), 2) if elapsed_ms is not None else None,
        "body_preview": body[:400],
    }
