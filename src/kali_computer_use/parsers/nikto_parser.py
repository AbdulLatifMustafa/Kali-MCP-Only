"""Parser for Nikto JSON and plain text scan output."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

_ITEM_RE = re.compile(r"^\+\s*(?:\[(\d+)\]\s*)?([^:]+):\s*(.+)$")


def parse_nikto_output(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if text.startswith("{") or text.startswith("["):
        try:
            obj = json.loads(text)
            if isinstance(obj, list):
                obj = obj[0] if obj else {}
            items = [
                {
                    "id": str(v.get("id", "")),
                    "method": v.get("method", "GET"),
                    "path": v.get("url", "/"),
                    "message": v.get("msg", ""),
                    "references": v.get("OSVDB", "") or "",
                }
                for v in obj.get("vulnerabilities", [])
                if isinstance(v, dict)
            ]
            return {
                "tool": "nikto",
                "format": "json",
                "host": obj.get("host", ""),
                "port": int(obj.get("port", 0) or 0),
                "item_count": len(items),
                "items": items,
            }
        except (json.JSONDecodeError, ValueError) as exc:
            logging.getLogger(__name__).debug("nikto JSON parse fallback to text: %s", exc)

    items: list[dict[str, Any]] = []
    host = ""
    port = 0
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith("+ Target IP:"):
            host = s.split(":", 1)[1].strip()
            continue
        if s.startswith("+ Target Port:"):
            p_s = s.split(":", 1)[1].strip()
            if p_s.isdigit():
                port = int(p_s)
            continue
        if any(s.startswith(pfx) for pfx in ("+ Target ", "+ Start Time", "+ End Time", "+ Server:", "+ 1 host")):
            continue
        if re.match(r"^\+\s*\d+\s+requests:", s):
            continue
        m = _ITEM_RE.match(s)
        if m:
            items.append({
                "id": m.group(1) or "",
                "method": "GET",
                "path": m.group(2).strip(),
                "message": m.group(3).strip(),
                "references": "",
            })
    return {
        "tool": "nikto",
        "format": "text",
        "host": host,
        "port": port,
        "item_count": len(items),
        "items": items,
    }
