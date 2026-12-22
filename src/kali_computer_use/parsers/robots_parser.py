"""Parser for robots.txt identifying sensitive disallowed paths."""

from __future__ import annotations

from typing import Any

_SENSITIVE_HINTS = ("admin", "backup", "config", "bak", "secret", "private", "internal", "debug", "api", "env", "db", "sql", "login")


def parse_robots_txt(raw: str) -> dict[str, Any]:
    agents: list[str] = []
    disallow: list[str] = []
    allow: list[str] = []
    for ln in raw.splitlines():
        s = ln.split("#", 1)[0].strip()
        if not s or ":" not in s:
            continue
        k, v = s.split(":", 1)
        kl, vs = k.strip().lower(), v.strip()
        if kl == "user-agent" and vs not in agents:
            agents.append(vs)
        elif kl == "disallow" and vs and vs not in disallow:
            disallow.append(vs)
        elif kl == "allow" and vs and vs not in allow:
            allow.append(vs)
    interesting = [p for p in disallow if any(h in p.lower() for h in _SENSITIVE_HINTS)]
    return {
        "tool": "robots_txt",
        "user_agents": agents,
        "disallow_paths": disallow,
        "allow_paths": allow,
        "interesting_paths": interesting,
    }
