"""SecurityToolset: Scope, Parsed Scan, Proof Engine, Advisor, Learning & Team (14 tools)."""

from __future__ import annotations

import base64
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer

from ..core.base import BaseToolRegistrar
from ..reporting.report_builder import build_report


class SecurityToolset(BaseToolRegistrar):
    """Handles Zero-LLM security verification, scope enforcement, tool intelligence & team orchestration."""

    category = "security"

    def register(self, server: MCPServer) -> None:
        mgr = self.mgr

        @server.tool(name="kali_scope_status", description="Return scope.json rules, HMAC status, time window, and nftables preview.")
        def kali_scope_status() -> str:
            def _op() -> dict[str, Any]:
                st = mgr.scope.status()
                st["nftables_preview"] = mgr.scope.render_nftables_rules() if mgr.scope.enabled else ""
                return st

            return self.guarded_call("kali_scope_status", {}, _op)

        @server.tool(name="kali_scope_apply", description="Apply strict nftables egress scope inside Kali VM (Level 4 approval required).")
        def kali_scope_apply(approval_id: str | None = None) -> str:
            def _op() -> dict[str, Any]:
                if not mgr.scope.enabled:
                    raise ValueError("scope.json is not enabled")
                sig_ok, sig_msg = mgr.scope.verify_signature()
                if not sig_ok:
                    raise ValueError(f"Scope signature invalid: {sig_msg}")
                b64 = base64.b64encode(mgr.scope.render_nftables_rules().encode("utf-8")).decode("ascii")
                r = mgr.guest.run_shell(f"printf '%s' '{b64}' | base64 -d > /tmp/kcu_scope.nft && nft -f /tmp/kcu_scope.nft && nft list table inet kcu_scope", timeout_sec=15.0)
                return {"returncode": r.returncode, "applied": r.returncode == 0, "stdout": r.stdout, "stderr": r.stderr}

            return self.guarded_call("kali_scope_apply", {}, _op, approval_id=approval_id)

        @server.tool(name="kali_parsed_scan", description="Run structured scan (nmap/curl/robots/whatweb/nikto) -> JSON, SQLite, confidence & attack graph.")
        def kali_parsed_scan(
            target_url: str, tools: list[str] | None = None, nikto_maxtime: int = 8, approval_id: str | None = None,
        ) -> str:
            return self.guarded_call(
                "kali_parsed_scan", {"target_url": target_url, "tools": tools, "nikto_maxtime": nikto_maxtime},
                lambda: mgr.pipeline.run_parsed_scan(target_url, tools=tools, nikto_maxtime=nikto_maxtime),
                approval_id=approval_id,
            )

        @server.tool(name="kali_verify_finding", description="Fresh replay + negative control + evidence gate + Ed25519 signed PoC bundle + Sigma/Suricata.")
        def kali_verify_finding(finding_id: str, capture_screenshot: bool = False, approval_id: str | None = None) -> str:
            return self.guarded_call(
                "kali_verify_finding", {"finding_id": finding_id, "capture_screenshot": capture_screenshot},
                lambda: mgr.pipeline.verify_finding(finding_id, capture_screenshot=capture_screenshot),
                approval_id=approval_id,
            )

        @server.tool(name="kali_finding_list", description="List deduplicated SQLite findings sorted by composite risk score.")
        def kali_finding_list(status: str | None = None, severity: str | None = None, min_confidence: float = 0.0) -> str:
            return self.guarded_call(
                "kali_finding_list", {"status": status, "severity": severity, "min_confidence": min_confidence},
                lambda: {
                    "count": len(items := mgr.security_db.list_findings(status=status, severity=severity, min_confidence=min_confidence)),
                    "findings": items,
                    "summary": mgr.security_db.summary_stats(),
                },
            )

        @server.tool(name="kali_attack_graph", description="Return deterministic zero-LLM attack graph correlations and risk scores.")
        def kali_attack_graph(target_id: str | None = None) -> str:
            return self.guarded_call(
                "kali_attack_graph", {"target_id": target_id},
                lambda: {"edge_count": len(edges := mgr.security_db.list_attack_edges(target_id=target_id)), "edges": edges},
            )

        @server.tool(name="kali_retest_finding", description="Closed-loop fix verification: re-run PoC and mark REMEDIATED if fixed.")
        def kali_retest_finding(finding_id: str, approval_id: str | None = None) -> str:
            return self.guarded_call("kali_retest_finding", {"finding_id": finding_id}, lambda: mgr.pipeline.retest_finding(finding_id), approval_id=approval_id)

        @server.tool(name="kali_export_report", description="Export offline security report (md/html/json) with stats, calibration & hash chain.")
        def kali_export_report(format: Literal["md", "html", "json"] = "md") -> str:
            return self.guarded_call("kali_export_report", {"format": format}, lambda: build_report(mgr.security_db, mgr.config.data_path / "reports", fmt=format))

        @server.tool(name="kali_tool_catalog", description="Return 58-tool engineering catalog + live installed Kali CLI tools.")
        def kali_tool_catalog(category: str | None = None, include_vm_tools: bool = True, refresh_vm_tools: bool = False) -> str:
            return self.guarded_call(
                "kali_tool_catalog", {"category": category, "include_vm_tools": include_vm_tools},
                lambda: mgr.advisor.get_catalog(category=category, include_vm_tools=include_vm_tools, refresh_vm_tools=refresh_vm_tools),
            )

        @server.tool(name="kali_recommend_tools", description="Return disciplined engineering workflow, prior learned lessons & guardrails for any goal.")
        def kali_recommend_tools(goal: str, target_url: str | None = None) -> str:
            return self.guarded_call("kali_recommend_tools", {"goal": goal, "target_url": target_url}, lambda: mgr.advisor.recommend_workflow(goal, target_url=target_url))

        @server.tool(name="kali_engineering_brief", description="Return concise situational brief: scope, findings, chain integrity & next actions.")
        def kali_engineering_brief() -> str:
            return self.guarded_call("kali_engineering_brief", {}, mgr.advisor.engineering_brief)

        @server.tool(name="kali_learn_feedback", description="Persist an engineering lesson, verified pattern, or false-positive trap in SQLite.")
        def kali_learn_feedback(
            topic: str, lesson: str, tool_name: str = "", workflow_type: str = "general",
            outcome: str = "success", confidence_boost: float = 0.1, source: str = "ai",
        ) -> str:
            return self.guarded_call(
                "kali_learn_feedback", {"topic": topic, "tool_name": tool_name, "workflow_type": workflow_type, "outcome": outcome},
                lambda: mgr.team.learn_feedback(
                    topic=topic, lesson=lesson, tool_name=tool_name, workflow_type=workflow_type,
                    outcome=outcome, confidence_boost=confidence_boost, source=source,
                ),
            )

        @server.tool(name="kali_team_status", description="Return 5-role team readiness, tool reliability telemetry, AI lessons & recent runs.")
        def kali_team_status() -> str:
            return self.guarded_call("kali_team_status", {}, mgr.team.status)

        @server.tool(name="kali_team_run", description="Execute full 5-role Engineering Team pipeline (Preflight -> Recon -> Verify -> Learn -> Report).")
        def kali_team_run(
            goal: str, target_url: str | None = None, tools: list[str] | None = None,
            verify_top_n: int = 2, capture_screenshot: bool = False,
            export_format: Literal["md", "html", "json"] = "md", nikto_maxtime: int = 8,
            approval_id: str | None = None,
        ) -> str:
            return self.guarded_call(
                "kali_team_run", {"goal": goal, "target_url": target_url, "tools": tools, "verify_top_n": verify_top_n, "export_format": export_format},
                lambda: mgr.team.run_team_workflow(
                    goal=goal, target_url=target_url, tools=tools, verify_top_n=verify_top_n,
                    capture_screenshot=capture_screenshot, export_format=export_format, nikto_maxtime=nikto_maxtime,
                ),
                approval_id=approval_id,
                auth_params={
                    "goal": goal, "target_url": target_url, "tools": tools,
                    "verify_top_n": verify_top_n, "capture_screenshot": capture_screenshot,
                    "export_format": export_format, "nikto_maxtime": nikto_maxtime,
                },
            )
