"""WorkflowToolset: Persistent Task Planner, Safe Recovery & SHA-256 Evidence (8 tools)."""

from __future__ import annotations

import logging
from typing import Any, Literal

from mcp.server.mcpserver import MCPServer

from ..core.base import BaseToolRegistrar


class WorkflowToolset(BaseToolRegistrar):
    """Handles autonomous persistent task tracking, failure recovery, and evidence manifests."""

    category = "workflow"

    def register(self, server: MCPServer) -> None:
        mgr = self.mgr

        @server.tool(name="kali_task_create", description="Create a persistent multi-step task plan with isolated SHA-256 evidence dir.")
        def kali_task_create(objective: str, steps: list[dict[str, Any]], task_id: str | None = None) -> str:
            return self.guarded_call(
                "kali_task_create", {"objective": objective, "step_count": len(steps), "task_id": task_id},
                lambda: mgr.planner.create_task(objective=objective, steps=steps, task_id=task_id).model_dump(),
            )

        @server.tool(name="kali_task_status", description="Read persistent task state, steps, observations, and evidence directory.")
        def kali_task_status(task_id: str) -> str:
            return self.guarded_call("kali_task_status", {"task_id": task_id}, lambda: mgr.planner.get_task(task_id).model_dump())

        @server.tool(name="kali_task_update_step", description="Update a task step status, result, observation, and evidence link.")
        def kali_task_update_step(
            task_id: str, step_id: str,
            status: Literal["pending", "in_progress", "completed", "failed", "skipped"],
            actual_result: str = "", observation: str = "", evidence_ref: str = "",
            task_status: Literal["planned", "in_progress", "paused", "completed", "failed", "cancelled", "emergency_stopped"] | None = None,
        ) -> str:
            return self.guarded_call(
                "kali_task_update_step", {"task_id": task_id, "step_id": step_id, "status": status},
                lambda: mgr.planner.update_step(
                    task_id, step_id, status=status, actual_result=actual_result,
                    observation=observation, evidence_ref=evidence_ref, task_status=task_status,
                ).model_dump(),
            )

        @server.tool(name="kali_task_resume", description="Resume an interrupted task by refreshing live context and returning the next step.")
        def kali_task_resume(task_id: str) -> str:
            def _op() -> dict[str, Any]:
                rec = mgr.planner.get_task(task_id)
                shot, vis = mgr.visual.inspect(fmt="jpeg", max_width=1280, include_windows=True)
                rec = mgr.planner.update_session_context(
                    task_id, active_window=vis.get("active_window"), open_windows=vis.get("open_windows"),
                    last_screenshot_sha256=shot.sha256, observation=f"Resumed session; ui_state={vis.get('ui_state')}",
                )
                nxt = rec.next_pending_step()
                return {
                    "task_id": rec.task_id, "objective": rec.objective, "status": rec.status,
                    "completed_steps": [s.step_id for s in rec.steps if s.status == "completed"],
                    "next_step": nxt.model_dump() if nxt else None, "ui_state": vis.get("ui_state"),
                    "active_window": vis.get("active_window"), "open_windows_count": vis.get("open_windows_count"),
                    "last_screenshot_sha256": shot.sha256,
                }

            return self.guarded_call("kali_task_resume", {"task_id": task_id}, _op)

        @server.tool(name="kali_task_list", description="List recent persistent tasks with completion counts and evidence dirs.")
        def kali_task_list(limit: int = 20) -> str:
            return self.guarded_call("kali_task_list", {"limit": limit}, lambda: {"tasks": mgr.planner.list_tasks(limit=limit)})

        @server.tool(name="kali_diagnose_and_recover", description="Classify runtime failure and run safe idempotent recovery only.")
        def kali_diagnose_and_recover(
            error_text: str, diagnosis: str = "", expected_window: str | None = None,
            task_id: str | None = None, idempotent: bool = True, attempt_recovery: bool = True,
        ) -> str:
            return self.guarded_call(
                "kali_diagnose_and_recover",
                {"diagnosis": diagnosis, "expected_window": expected_window, "task_id": task_id, "idempotent": idempotent},
                lambda: mgr.recovery.diagnose_and_recover(
                    error_text, diagnosis=diagnosis, expected_window=expected_window,
                    task_id=task_id, idempotent=idempotent, attempt_recovery=attempt_recovery,
                ),
            )

        @server.tool(name="kali_evidence_record", description="Save an immutable write-once artifact (output/error/screenshot) with SHA-256.")
        def kali_evidence_record(
            task_id: str, label: str, content: str = "",
            kind: Literal["output", "error", "screenshot"] = "output", note: str = "",
        ) -> str:
            def _op() -> dict[str, Any]:
                if kind == "screenshot":
                    shot = mgr.screenshots.capture(fmt="png", max_width=1600)
                    return mgr.evidence.record_bytes(task_id, kind="screenshot", label=label, data=shot.image_bytes, ext=shot.fmt, note=note)
                return mgr.evidence.record_text(task_id, kind=kind, label=label, text=content, note=note)

            return self.guarded_call("kali_evidence_record", {"task_id": task_id, "kind": kind, "label": label}, _op)

        @server.tool(name="kali_evidence_summary", description="Verify SHA-256 integrity of every artifact in a task manifest and build summary.md.")
        def kali_evidence_summary(task_id: str) -> str:
            def _op() -> dict[str, Any]:
                tdata = None
                try:
                    tdata = mgr.planner.get_task(task_id).model_dump()
                except FileNotFoundError as exc:
                    logging.getLogger(__name__).debug("Task record not found for evidence summary %s: %s", task_id, exc)
                return mgr.evidence.generate_summary(task_id, task_data=tdata)

            return self.guarded_call("kali_evidence_summary", {"task_id": task_id}, _op)
