"""Rule-based Attack Graph correlation & composite Risk Scoring (Zero-LLM)."""

from __future__ import annotations

from typing import Any

SEVERITY_WEIGHTS = {
    "INFO": 1.0,
    "LOW": 2.5,
    "MEDIUM": 5.5,
    "HIGH": 8.0,
    "CRITICAL": 10.0,
}

# Correlation rules: (src_category, dst_category, relation, weight, explanation)
_CORRELATION_RULES = [
    (
        "version_disclosure",
        "outdated_software",
        "enables_targeted_exploit",
        1.4,
        "Exposed version banner lets attackers select known CVEs for the outdated component.",
    ),
    (
        "missing_security_headers",
        "cookie_missing_flags",
        "amplifies_session_hijacking",
        1.8,
        "Missing CSP paired with cookies lacking HttpOnly/Secure greatly increases session theft impact.",
    ),
    (
        "robots_sensitive_paths",
        "admin_unauthenticated_access",
        "reveals_exposed_admin",
        2.0,
        "robots.txt advertises a sensitive administrative route that lacks authentication.",
    ),
    (
        "robots_sensitive_paths",
        "cookie_missing_flags",
        "targets_weak_session",
        1.2,
        "Exposed administrative paths increase the value of hijacking insecure session cookies.",
    ),
]


def build_attack_graph(findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, float]]:
    """Build directed correlation edges and compute composite Risk Scores per finding."""
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        if f.get("status") in ("REFUTED", "REMEDIATED"):
            continue
        by_cat.setdefault(f["category"], []).append(f)

    edges: list[dict[str, Any]] = []
    degree: dict[str, int] = {f["finding_id"]: 0 for f in findings}

    for src_cat, dst_cat, rel, weight, expl in _CORRELATION_RULES:
        for sf in by_cat.get(src_cat, []):
            for df in by_cat.get(dst_cat, []):
                edges.append({
                    "src_node": sf["finding_id"],
                    "dst_node": df["finding_id"],
                    "relation": rel,
                    "weight": weight,
                    "explanation": expl,
                })
                degree[sf["finding_id"]] = degree.get(sf["finding_id"], 0) + 1
                degree[df["finding_id"]] = degree.get(df["finding_id"], 0) + 1

    risk_scores: dict[str, float] = {}
    for f in findings:
        fid = f["finding_id"]
        if f.get("status") in ("REFUTED", "REMEDIATED"):
            risk_scores[fid] = 0.0
            continue
        sev_w = SEVERITY_WEIGHTS.get(str(f.get("severity", "INFO")).upper(), 1.0)
        conf = max(0.1, float(f.get("confidence_score", 0.35)))
        deg = degree.get(fid, 0)
        risk_scores[fid] = round(min(10.0, sev_w * conf * (1.0 + 0.22 * deg)), 2)

    return edges, risk_scores
