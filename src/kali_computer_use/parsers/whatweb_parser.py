"""Parser for WhatWeb JSON (--log-json=-) and plain text output."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

_PLUGIN_RE = re.compile(r"([A-Za-z0-9_-]+)\[([^\]]*)\]")


def parse_whatweb_output(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if text.startswith("[") or text.startswith("{"):
        try:
            payload = json.loads(text)
            rows = payload if isinstance(payload, list) else [payload]
            if rows and isinstance(rows[0], dict):
                r = rows[0]
                plugins = r.get("plugins") or {}
                techs = []
                for name, meta in plugins.items():
                    if not isinstance(meta, dict):
                        continue
                    vers = meta.get("version") or []
                    strs = meta.get("string") or []
                    techs.append({
                        "name": name,
                        "version": vers[0] if vers else "",
                        "string": strs[0] if strs else "",
                    })
                return {
                    "tool": "whatweb",
                    "format": "json",
                    "url": r.get("target", ""),
                    "http_status": r.get("http_status", 0),
                    "technologies": techs,
                }
        except json.JSONDecodeError as exc:
            logging.getLogger(__name__).debug("whatweb JSON parse fallback to text: %s", exc)

    # Plain-text fallback
    m_url = re.match(r"(\S+)\s+\[(\d+)[^\]]*\]\s*(.*)", text)
    url = m_url.group(1) if m_url else ""
    status = int(m_url.group(2)) if m_url else 0
    rest = m_url.group(3) if m_url else text
    techs = [{"name": n, "version": v if re.match(r"^[\d.]+", v) else "", "string": v} for n, v in _PLUGIN_RE.findall(rest)]
    return {
        "tool": "whatweb",
        "format": "text",
        "url": url,
        "http_status": status,
        "technologies": techs,
    }
