"""Offline Knowledge Base: CWE / OWASP / MITRE / Remediation / Sigma / Suricata templates."""

from __future__ import annotations

import re
from typing import Any

from ..core.helpers import sha256_text

KNOWLEDGE_BASE: dict[str, dict[str, Any]] = {
    "cookie_missing_flags": {
        "cwe": "CWE-614 / CWE-1004",
        "owasp": "A05:2021 Security Misconfiguration",
        "mitre": "T1539 Steal Web Session Cookie",
        "severity": "MEDIUM",
        "hardening": "Set-Cookie: SESSIONID=<val>; Path=/; HttpOnly; Secure; SameSite=Lax",
        "sigma_title": "Session Cookie Issued Without HttpOnly/Secure Flags",
        "suricata_msg": "KCU Session cookie lacking HttpOnly or Secure attribute",
        "suricata_pattern": 'content:"Set-Cookie|3a|"; content:!"HttpOnly"; nocase;',
    },
    "missing_security_headers": {
        "cwe": "CWE-693",
        "owasp": "A05:2021 Security Misconfiguration",
        "mitre": "T1189 Drive-by Compromise",
        "severity": "LOW",
        "hardening": (
            "Content-Security-Policy: default-src 'self'\n"
            "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
            "X-Content-Type-Options: nosniff\n"
            "X-Frame-Options: DENY\n"
            "Referrer-Policy: strict-origin-when-cross-origin"
        ),
        "sigma_title": "HTTP Response Missing Core Security Headers",
        "suricata_msg": "KCU HTTP response missing CSP/XCTO security headers",
        "suricata_pattern": 'content:"HTTP/1."; content:!"X-Content-Type-Options"; nocase;',
    },
    "version_disclosure": {
        "cwe": "CWE-200",
        "owasp": "A05:2021 Security Misconfiguration",
        "mitre": "T1592 Gather Victim Host Information",
        "severity": "LOW",
        "hardening": "Apache: ServerTokens Prod / ServerSignature Off | PHP: expose_php = Off | Nginx: server_tokens off;",
        "sigma_title": "Web Server Technology Version Header Exposed",
        "suricata_msg": "KCU Verbose Server/X-Powered-By version banner disclosed",
        "suricata_pattern": 'content:"X-Powered-By|3a|"; nocase;',
    },
    "robots_sensitive_paths": {
        "cwe": "CWE-200 / CWE-538",
        "owasp": "A01:2021 Broken Access Control",
        "mitre": "T1595 Active Scanning",
        "severity": "INFO",
        "hardening": "Enforce strict server-side authentication on admin/backup routes; never rely on robots.txt for security.",
        "sigma_title": "Sensitive Administrative Paths Listed in robots.txt",
        "suricata_msg": "KCU Probe against robots.txt disallowed administrative path",
        "suricata_pattern": 'http.uri; content:"/admin/"; nocase;',
    },
    "admin_unauthenticated_access": {
        "cwe": "CWE-306 / CWE-862",
        "owasp": "A01:2021 Broken Access Control",
        "mitre": "T1078 Valid Accounts / Bypass",
        "severity": "CRITICAL",
        "hardening": "Require authenticated session + RBAC check on every admin route; default-deny unauthenticated requests (401/403).",
        "sigma_title": "Unauthenticated Access to Administrative Endpoint",
        "suricata_msg": "KCU Unauthenticated 200 OK response on administrative route",
        "suricata_pattern": 'http.uri; content:"/admin"; http.statcode; content:"200";',
    },
    "outdated_software": {
        "cwe": "CWE-1104",
        "owasp": "A06:2021 Vulnerable and Outdated Components",
        "mitre": "T1190 Exploit Public-Facing Application",
        "severity": "MEDIUM",
        "hardening": "Upgrade Apache httpd, PHP, Nginx, and OpenSSH to latest supported patched releases.",
        "sigma_title": "Outdated Web Stack Component Detected",
        "suricata_msg": "KCU Outdated server software version banner detected",
        "suricata_pattern": 'content:"Server|3a|"; nocase;',
    },
    "nikto_finding": {
        "cwe": "CWE-16",
        "owasp": "A05:2021 Security Misconfiguration",
        "mitre": "T1595 Active Scanning",
        "severity": "INFO",
        "hardening": "Review the affected endpoint configuration, restrict unnecessary methods/files, and re-run PoC verification.",
        "sigma_title": "Web Vulnerability Scanner Anomaly Detected",
        "suricata_msg": "KCU Nikto-identified web configuration anomaly",
        "suricata_pattern": 'flow:to_server,established; http.header; content:"Nikto"; nocase;',
    },
}

# Offline version advisory thresholds (minimum recommended major.minor.patch)
_VERSION_ADVISORIES = [
    ("apache", re.compile(r"apache(?:\s+httpd)?[/\s]+(\d+)\.(\d+)\.(\d+)", re.IGNORECASE), (2, 4, 62), "Apache httpd < 2.4.62 may miss security fixes"),
    ("php", re.compile(r"php[/\s]+(\d+)\.(\d+)\.(\d+)", re.IGNORECASE), (8, 3, 15), "PHP < 8.3.15 is behind current supported security branches"),
    ("nginx", re.compile(r"nginx[/\s]+(\d+)\.(\d+)\.(\d+)", re.IGNORECASE), (1, 26, 2), "Nginx < 1.26.2 should be upgraded to current stable"),
]


def get_rule_metadata(category: str) -> dict[str, Any]:
    return dict(KNOWLEDGE_BASE.get(category, KNOWLEDGE_BASE["nikto_finding"]))


def check_outdated_versions(banner_text: str) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    for product, rx, min_ver, msg in _VERSION_ADVISORIES:
        m = rx.search(banner_text)
        if not m:
            continue
        found = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if found < min_ver:
            hits.append({
                "product": product,
                "detected_version": ".".join(map(str, found)),
                "recommended_min": ".".join(map(str, min_ver)),
                "message": msg,
            })
    return hits


def generate_defense_bundle(finding: dict[str, Any]) -> dict[str, str]:
    """Generate offline Sigma YAML, Suricata rule, and hardening snippet for a finding."""
    meta = get_rule_metadata(finding.get("category", "nikto_finding"))
    fid = finding.get("finding_id", "fnd")
    title = finding.get("title", meta["sigma_title"])
    sev = str(finding.get("severity", "low")).lower()
    repro = finding.get("repro_command", "")

    sigma_yaml = (
        f"title: {meta['sigma_title']} ({fid})\n"
        f"id: kcu-{fid}\n"
        f"status: experimental\n"
        f"description: Auto-generated detection rule for '{title}' ({meta['cwe']}).\n"
        f"level: {sev if sev in ('informational', 'low', 'medium', 'high', 'critical') else 'medium'}\n"
        f"logsource:\n"
        f"  category: webserver\n"
        f"detection:\n"
        f"  selection:\n"
        f"    finding_category: {finding.get('category', '')}\n"
        f"  condition: selection\n"
        f"tags:\n"
        f"  - attack.{meta['mitre'].split()[0].lower()}\n"
    )
    sid = 9100000 + (int(sha256_text(fid)[:8], 16) % 90000)
    suricata_rule = (
        f'alert http any any -> any any (msg:"{meta["suricata_msg"]} [{fid}]"; '
        f'{meta["suricata_pattern"]} classtype:web-application-attack; sid:{sid}; rev:1;)'
    )
    return {
        "sigma_yaml": sigma_yaml,
        "suricata_rule": suricata_rule,
        "hardening_snippet": meta["hardening"],
        "retest_command": repro,
    }
