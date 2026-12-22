"""Integrated Engineering Team Orchestrator with AI Learning Memory (English, Zero-LLM Core).

Coordinates 5 specialized engineering roles across ALL tool layers:
  1. Scope & Preflight Lead       - VM health, ScopeGuard, prior AI lessons & tool telemetry
  2. Recon & Discovery Specialist - Live Kali CLI discovery + structured parsed scan
  3. Verification Engineer        - Fresh-context replay, negative control, PoC bundle & SHA-256 chain
  4. Defense & Correlation Lead   - Attack graph, risk scoring, drift & auto-learning lessons
  5. Reporting & QA Lead          - Hash-chain audit + offline MD/HTML/JSON report
"""

from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from ..reporting.report_builder import build_report
from ..security.scope_guard import ScopeGuard
from ..storage.security_db import SecurityDB
from .tool_advisor import ToolAdvisor

if TYPE_CHECKING:
    from ..scanner.pipeline import SecurityPipeline


class EngineeringTeamEngine:
    """Runs multi-role security engineering workflows and learns from AI feedback & execution history."""

    def __init__(
        self,
        *,
        db: SecurityDB,
        scope: ScopeGuard,
        advisor: ToolAdvisor,
        pipeline: SecurityPipeline,
        reports_dir: Path,
    ) -> None:
        self.db = db
        self.scope = scope
        self.advisor = advisor
        self.pipeline = pipeline
        self.reports_dir = Path(reports_dir)

    def learn_feedback(
        self,
        *,
        topic: str,
        lesson: str,
        tool_name: str = "",
        workflow_type: str = "general",
        outcome: str = "success",
        confidence_boost: float = 0.1,
        source: str = "ai",
    ) -> dict[str, Any]:
        """Persist an engineering lesson or false-positive insight taught by the AI or operator."""
        return self.db.record_lesson(
            topic=topic,
            lesson_text=lesson,
            workflow_type=workflow_type,
            tool_name=tool_name,
            outcome=outcome,
            confidence_boost=confidence_boost,
            source=source,
        )

    def status(self) -> dict[str, Any]:
        metrics = self.db.list_tool_metrics()
        lessons = self.db.list_lessons(limit=20)
        runs = self.db.list_team_runs(limit=10)
        reliable_tools = [m for m in metrics if m["success_rate"] >= 0.8]
        weak_tools = [m for m in metrics if m["calls"] >= 2 and m["success_rate"] < 0.7]
        return {
            "roles": [
                "scope_preflight_lead",
                "recon_discovery_specialist",
                "verification_engineer",
                "defense_correlation_architect",
                "reporting_qa_lead",
            ],
            "telemetry_tools_tracked": len(metrics),
            "reliable_tools": reliable_tools[:10],
            "weak_tools_to_review": weak_tools[:10],
            "stored_lessons_count": len(lessons),
            "recent_lessons": lessons[:10],
            "recent_team_runs": runs[:5],
            "db_summary": self.db.summary_stats(),
        }

    def run_team_workflow(
        self,
        *,
        goal: str,
        target_url: str | None = None,
        tools: list[str] | None = None,
        verify_top_n: int = 2,
        capture_screenshot: bool = False,
        export_format: Literal["md", "html", "json"] = "md",
        nikto_maxtime: int = 8,
    ) -> dict[str, Any]:
        run_id = f"team_{uuid.uuid4().hex[:10]}"
        t0 = time.perf_counter()
        role_logs: list[dict[str, Any]] = []
        lessons_applied: list[str] = []
        new_lessons: list[dict[str, Any]] = []

        # --- Role 1: Scope & Preflight Lead ---
        plan = self.advisor.recommend_workflow(goal, target_url=target_url)
        prior_lessons = self.db.list_lessons(workflow_type=plan["workflow_type"], limit=10)
        for lsn in prior_lessons:
            self.db.bump_lesson_use(lsn["lesson_id"])
            lessons_applied.append(f"{lsn['lesson_id']}: {lsn['lesson_text']}")

        scope_st = self.scope.status()
        target = (target_url or "").strip()
        scope_ok = True
        scope_msg = "no_target_specified"
        if target:
            chk = self.scope.check_target(target)
            scope_ok = chk.allowed
            scope_msg = chk.reason
        role_logs.append({
            "role": "scope_preflight_lead",
            "ok": scope_ok,
            "workflow_type": plan["workflow_type"],
            "scope_status": scope_msg,
            "signature_ok": scope_st["signature_ok"],
            "lessons_applied_count": len(prior_lessons),
        })
        if target and not scope_ok:
            summary = {"blocked": True, "reason": scope_msg, "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2)}
            self.db.record_team_run(
                run_id=run_id, goal=goal, target_url=target, status="blocked_by_scope",
                roles=role_logs, lessons_applied=lessons_applied, summary=summary,
            )
            return {"run_id": run_id, "status": "blocked_by_scope", "roles": role_logs, "lessons_applied": lessons_applied, "summary": summary}

        # --- Role 2: Recon & Discovery Specialist ---
        cli_tools = self.advisor.discover_kali_cli_tools(refresh=False)
        installed_cli = [k for k, v in cli_tools.items() if v.get("installed") is True]
        scan_result: dict[str, Any] | None = None
        if target:
            scan_result = self.pipeline.run_parsed_scan(target, tools=tools, nikto_maxtime=nikto_maxtime)
            role_logs.append({
                "role": "recon_discovery_specialist",
                "ok": True,
                "kali_cli_available": len(installed_cli),
                "findings_discovered": scan_result["findings_count"],
                "attack_edges_found": scan_result["attack_edges_count"],
                "drift": scan_result["drift"],
            })
        else:
            role_logs.append({
                "role": "recon_discovery_specialist",
                "ok": True,
                "kali_cli_available": len(installed_cli),
                "note": "Skipped active scan (no target_url provided); reviewed existing DB state.",
            })

        # --- Role 3: Verification Engineer ---
        verified_results: list[dict[str, Any]] = []
        candidates = [
            f for f in self.db.list_findings()
            if f["status"] in ("HYPOTHESIS", "OBSERVED", "REPRODUCED")
        ][: max(0, min(int(verify_top_n), 10))]
        for cand in candidates:
            try:
                vr = self.pipeline.verify_finding(cand["finding_id"], capture_screenshot=capture_screenshot)
                verified_results.append({
                    "finding_id": cand["finding_id"],
                    "title": cand["title"],
                    "status": vr["status"],
                    "confidence": vr["confidence_score"],
                })
                # Auto-learn only from decisive outcomes, never persisting target-controlled text
                status = vr["status"]
                if status in ("VERIFIED", "REFUTED"):
                    lsn = self.learn_feedback(
                        topic=cand["category"],
                        lesson=f"Verification of a '{cand['category']}' finding ended as {status}.",
                        tool_name="kali_verify_finding",
                        workflow_type=plan["workflow_type"],
                        outcome="verified" if status == "VERIFIED" else "refuted",
                        confidence_boost=0.12 if status == "VERIFIED" else -0.10,
                        source="auto_verifier",
                    )
                    new_lessons.append(lsn)
            except Exception as exc:
                verified_results.append({"finding_id": cand["finding_id"], "status": "error", "error": str(exc)})
        role_logs.append({
            "role": "verification_engineer",
            "ok": True,
            "attempted": len(candidates),
            "results": verified_results,
        })

        # --- Role 4: Defense & Correlation Architect ---
        edges = self.db.list_attack_edges()
        brief = self.advisor.engineering_brief()
        role_logs.append({
            "role": "defense_correlation_architect",
            "ok": True,
            "attack_edges_count": len(edges),
            "unverified_remaining": brief["unverified_count"],
            "verified_total": brief["verified_count"],
            "new_lessons_learned": len(new_lessons),
        })

        # --- Role 5: Reporting & QA Lead ---
        chain = self.db.verify_evidence_chain()
        report = build_report(self.db, self.reports_dir, fmt=export_format)
        role_logs.append({
            "role": "reporting_qa_lead",
            "ok": chain["integrity_ok"],
            "evidence_chain_ok": chain["integrity_ok"],
            "chain_links": chain["total_links"],
            "report_path": report["path"],
            "report_format": report["format"],
        })

        summary = {
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "findings_total": brief["db_summary"]["total_findings"],
            "verified_total": brief["verified_count"],
            "unverified_remaining": brief["unverified_count"],
            "attack_edges_count": len(edges),
            "evidence_chain_ok": chain["integrity_ok"],
            "lessons_applied": len(lessons_applied),
            "new_lessons_learned": len(new_lessons),
            "report_path": report["path"],
            "next_actions": brief["recommended_next_actions"],
        }
        self.db.record_team_run(
            run_id=run_id, goal=goal, target_url=target, status="completed",
            roles=role_logs, lessons_applied=lessons_applied, summary=summary,
        )
        return {
            "run_id": run_id,
            "status": "completed",
            "roles": role_logs,
            "lessons_applied": lessons_applied,
            "new_lessons_learned": new_lessons,
            "summary": summary,
        }
