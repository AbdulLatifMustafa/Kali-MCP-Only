"""Offline report builder (Markdown / HTML / JSON) from SecurityDB (Zero-LLM)."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from ..storage.security_db import SecurityDB


def build_report(
    db: SecurityDB,
    out_dir: Path,
    *,
    fmt: Literal["md", "html", "json"] = "md",
    title: str = "Kali-MCP-Only v2.0 Security Verification Report",
) -> dict[str, Any]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stats = db.summary_stats()
    findings = db.list_findings()
    edges = db.list_attack_edges()
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    payload = {
        "title": title,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": stats,
        "findings": findings,
        "attack_edges": edges,
    }

    if fmt == "json":
        p = out_dir / f"report_{ts}.json"
        p.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return {"format": "json", "path": str(p), "summary": stats}

    if fmt == "md":
        lines = [
            f"# {title}",
            "",
            f"- **Generated:** {payload['generated_at']}",
            f"- **Total Findings:** {stats['total_findings']} | **Targets:** {stats['targets']} | **Observations:** {stats['observations']}",
            f"- **Verification Rate:** {stats['verification_rate'] * 100:.1f}% | **False Positive Rate:** {stats['false_positive_rate'] * 100:.1f}%",
            f"- **Calibration (Brier / Temp):** `brier={stats.get('calibration', {}).get('brier_score')}` | `T={stats.get('calibration', {}).get('temperature', 1.0)}` (n={stats.get('calibration', {}).get('sample_count', 0)})",
            f"- **Evidence Chain Integrity:** `{'OK' if stats['evidence_chain']['integrity_ok'] else 'TAMPERED'}` ({stats['evidence_chain']['total_links']} links)",
            "",
            "## Findings (Sorted by Composite Risk Score)",
            "",
            "| ID | Severity | Status | Confidence | Risk | Category | Title | Tools |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for f in findings:
            lines.append(
                f"| `{f['finding_id']}` | **{f['severity']}** | `{f['status']}` | "
                f"{f['confidence_score']*100:.0f}% | {f['risk_score']:.2f} | `{f['category']}` | "
                f"{f['title']} | {', '.join(f['tools_seen'])} |"
            )
        if edges:
            lines += ["", "## Attack Graph Correlations (Zero-LLM)", ""]
            for e in edges:
                lines.append(f"- `{e['src_node']}` **→ {e['relation']} →** `{e['dst_node']}` (w={e['weight']}): {e['explanation']}")
        lines += ["", "## Remediation & Defense Rules", ""]
        for f in findings:
            dr = db.get_defense_rule(f["finding_id"])
            if not dr:
                continue
            lines += [
                f"### {f['title']} (`{f['finding_id']}` — {f['cwe']})",
                f"- **Hardening:** `{dr['hardening_snippet'].splitlines()[0]}`",
                f"- **Retest:** `{dr['retest_command']}`",
                "",
            ]
        p = out_dir / f"report_{ts}.md"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"format": "md", "path": str(p), "summary": stats}

    # HTML report
    rows_html = "\n".join(
        f"<tr><td><code>{html.escape(f['finding_id'])}</code></td>"
        f"<td class='sev-{f['severity'].lower()}'>{html.escape(f['severity'])}</td>"
        f"<td><code>{html.escape(f['status'])}</code></td>"
        f"<td>{f['confidence_score']*100:.0f}%</td>"
        f"<td>{f['risk_score']:.2f}</td>"
        f"<td>{html.escape(f['title'])}</td>"
        f"<td>{html.escape(', '.join(f['tools_seen']))}</td></tr>"
        for f in findings
    )
    chain_ok = "OK" if stats["evidence_chain"]["integrity_ok"] else "TAMPERED"
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><title>{html.escape(title)}</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0d1020;color:#e2e8f0;margin:28px}}
h1{{color:#22d3ee}} .stats{{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0}}
.card{{background:#181c36;border:1px solid #4c1d95;border-radius:10px;padding:12px 18px}}
table{{width:100%;border-collapse:collapse;background:#14182e;margin-top:16px}}
th,td{{padding:9px 11px;border-bottom:1px solid #2b2f52;text-align:left}}
th{{background:#1f2446;color:#c084fc}}
.sev-critical,.sev-high{{color:#f87171;font-weight:bold}} .sev-medium{{color:#fbbf24;font-weight:bold}}
.sev-low{{color:#38bdf8}} .sev-info{{color:#94a3b8}}
</style></head>
<body>
<h1>{html.escape(title)}</h1>
<div class="stats">
  <div class="card">Findings: <b>{stats['total_findings']}</b></div>
  <div class="card">Verified Rate: <b>{stats['verification_rate']*100:.1f}%</b></div>
  <div class="card">False Positive Rate: <b>{stats['false_positive_rate']*100:.1f}%</b></div>
  <div class="card">Brier Score: <b>{stats.get('calibration', {}).get('brier_score')}</b></div>
  <div class="card">Evidence Chain: <b>{chain_ok} ({stats['evidence_chain']['total_links']} links)</b></div>
</div>
<table><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Confidence</th><th>Risk</th><th>Title</th><th>Tools</th></tr></thead>
<tbody>{rows_html}</tbody></table>
</body></html>"""
    p = out_dir / f"report_{ts}.html"
    p.write_text(html_doc, encoding="utf-8")
    return {"format": "html", "path": str(p), "summary": stats}
