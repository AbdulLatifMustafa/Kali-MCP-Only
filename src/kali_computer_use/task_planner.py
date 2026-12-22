"""Autonomous Task Planner & Persistent Work Session Manager."""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from .evidence_manager import EvidenceManager

TaskStatus = Literal[
    "planned",
    "in_progress",
    "paused",
    "completed",
    "failed",
    "cancelled",
    "emergency_stopped",
]
StepStatus = Literal["pending", "in_progress", "completed", "failed", "skipped"]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TaskStep(BaseModel):
    step_id: str
    title: str
    tool_name: str = ""
    expected_result: str = ""
    actual_result: str = ""
    status: StepStatus = "pending"
    recovery_strategy: str = "inspect_and_report"
    idempotent: bool = True
    attempts: int = 0
    max_attempts: int = 3
    started_at: str | None = None
    completed_at: str | None = None
    evidence_refs: list[str] = Field(default_factory=list)


class SessionContext(BaseModel):
    current_app: str = ""
    active_window: dict[str, Any] = Field(default_factory=dict)
    open_windows: list[dict[str, Any]] = Field(default_factory=list)
    last_screenshot_sha256: str = ""
    pending_notes: list[str] = Field(default_factory=list)


class TaskRecord(BaseModel):
    task_id: str
    objective: str
    status: TaskStatus = "planned"
    created_at: str = Field(default_factory=_utc_now)
    updated_at: str = Field(default_factory=_utc_now)
    current_step_index: int = 0
    steps: list[TaskStep] = Field(default_factory=list)
    observations: list[dict[str, str]] = Field(default_factory=list)
    previous_actions: list[dict[str, Any]] = Field(default_factory=list)
    session_context: SessionContext = Field(default_factory=SessionContext)
    evidence_dir: str = ""

    def next_pending_step(self) -> TaskStep | None:
        for step in self.steps:
            if step.status in ("pending", "in_progress"):
                return step
        return None


class TaskPlanner:
    """Thread-safe persistent planner supporting interruption recovery & resumption."""

    def __init__(self, tasks_dir: Path, evidence: EvidenceManager) -> None:
        self.tasks_dir = Path(tasks_dir)
        self.tasks_dir.mkdir(parents=True, exist_ok=True)
        self.evidence = evidence
        self._lock = threading.RLock()

    def _task_file(self, task_id: str) -> Path:
        folder = self.tasks_dir / task_id
        folder.mkdir(parents=True, exist_ok=True)
        return folder / "task.json"

    def _save(self, task: TaskRecord) -> TaskRecord:
        task.updated_at = _utc_now()
        path = self._task_file(task.task_id)
        tmp = path.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
        tmp.write_text(task.model_dump_json(indent=2), encoding="utf-8")
        os.replace(tmp, path)
        return task

    def create_task(
        self,
        objective: str,
        steps: list[dict[str, Any]],
        task_id: str | None = None,
    ) -> TaskRecord:
        if not objective.strip():
            raise ValueError("Task objective cannot be empty")
        tid = (task_id or f"task_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}").strip()
        ev_dir = self.evidence.task_dir(tid)

        parsed_steps: list[TaskStep] = []
        for idx, raw in enumerate(steps, start=1):
            parsed_steps.append(
                TaskStep(
                    step_id=str(raw.get("step_id") or f"s{idx}"),
                    title=str(raw.get("title") or f"Step {idx}"),
                    tool_name=str(raw.get("tool_name") or ""),
                    expected_result=str(raw.get("expected_result") or ""),
                    recovery_strategy=str(raw.get("recovery_strategy") or "inspect_and_report"),
                    idempotent=bool(raw.get("idempotent", True)),
                    max_attempts=max(1, min(int(raw.get("max_attempts", 3)), 5)),
                )
            )

        rec = TaskRecord(
            task_id=tid,
            objective=objective.strip(),
            status="in_progress" if parsed_steps else "planned",
            steps=parsed_steps,
            evidence_dir=str(ev_dir),
        )
        with self._lock:
            self._save(rec)
        self.evidence.log_event(tid, "task_created", {"objective": rec.objective, "step_count": len(parsed_steps)})
        return rec

    def get_task(self, task_id: str) -> TaskRecord:
        path = self.tasks_dir / task_id / "task.json"
        if not path.is_file():
            raise FileNotFoundError(f"Unknown task_id: {task_id}")
        return TaskRecord.model_validate(json.loads(path.read_text(encoding="utf-8")))

    def list_tasks(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 100))
        items: list[TaskRecord] = []
        with self._lock:
            for p in self.tasks_dir.glob("*/task.json"):
                try:
                    items.append(TaskRecord.model_validate(json.loads(p.read_text(encoding="utf-8"))))
                except Exception as exc:
                    logging.getLogger(__name__).debug("Skipping invalid task file %s: %s", p, exc)
                    continue
        items.sort(key=lambda t: t.updated_at, reverse=True)
        return [
            {
                "task_id": t.task_id,
                "objective": t.objective,
                "status": t.status,
                "completed_steps": sum(1 for s in t.steps if s.status == "completed"),
                "total_steps": len(t.steps),
                "updated_at": t.updated_at,
                "evidence_dir": t.evidence_dir,
            }
            for t in items[:limit]
        ]

    def update_step(
        self,
        task_id: str,
        step_id: str,
        *,
        status: StepStatus,
        actual_result: str = "",
        observation: str = "",
        evidence_ref: str = "",
        task_status: TaskStatus | None = None,
    ) -> TaskRecord:
        with self._lock:
            rec = self.get_task(task_id)
            target_idx = None
            for idx, st in enumerate(rec.steps):
                if st.step_id == step_id:
                    target_idx = idx
                    break
            if target_idx is None:
                raise KeyError(f"Unknown step_id '{step_id}' in task '{task_id}'")

            step = rec.steps[target_idx]
            step.status = status
            if status == "in_progress":
                step.attempts += 1
                step.started_at = step.started_at or _utc_now()
            if status in ("completed", "failed", "skipped"):
                step.completed_at = _utc_now()
            if actual_result:
                step.actual_result = actual_result
            if evidence_ref and evidence_ref not in step.evidence_refs:
                step.evidence_refs.append(evidence_ref)

            rec.previous_actions.append(
                {
                    "timestamp": _utc_now(),
                    "step_id": step_id,
                    "status": status,
                    "actual_result": actual_result[:300],
                }
            )
            if len(rec.previous_actions) > 100:
                rec.previous_actions = rec.previous_actions[-100:]

            if observation:
                rec.observations.append({"timestamp": _utc_now(), "note": observation[:500]})

            next_step = rec.next_pending_step()
            if next_step is not None:
                rec.current_step_index = rec.steps.index(next_step)
            if task_status is not None:
                rec.status = task_status
            elif all(s.status in ("completed", "skipped") for s in rec.steps) and rec.steps:
                rec.status = "completed"
            elif status == "failed" and rec.status == "in_progress":
                rec.status = "paused"

            self._save(rec)
        self.evidence.log_event(
            task_id,
            "step_updated",
            {"step_id": step_id, "status": status, "actual_result": actual_result[:200]},
        )
        return rec

    def update_session_context(
        self,
        task_id: str,
        *,
        active_window: dict[str, Any] | None = None,
        open_windows: list[dict[str, Any]] | None = None,
        last_screenshot_sha256: str | None = None,
        observation: str = "",
    ) -> TaskRecord:
        with self._lock:
            rec = self.get_task(task_id)
            if active_window is not None:
                rec.session_context.active_window = active_window
                rec.session_context.current_app = str(active_window.get("process") or active_window.get("title") or "")
            if open_windows is not None:
                rec.session_context.open_windows = open_windows[:30]
            if last_screenshot_sha256:
                rec.session_context.last_screenshot_sha256 = last_screenshot_sha256
            if observation:
                rec.observations.append({"timestamp": _utc_now(), "note": observation[:500]})
            self._save(rec)
        return rec
