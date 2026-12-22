"""Minimal SessionManager for pure MCP-only Kali Linux VirtualBox control."""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from .audit import AuditLogger
from .config import AppConfig
from .error_recovery import ErrorRecoveryController
from .evidence_manager import EvidenceManager
from .guest_bridge import GuestBridge
from .guest_ops import GuestOperations
from .input_controller import InputController
from .intelligence.team_engine import EngineeringTeamEngine
from .intelligence.tool_advisor import ToolAdvisor
from .permissions import PermissionDeniedError, PermissionManager
from .scanner.pipeline import SecurityPipeline
from .screenshot_engine import ScreenshotEngine
from .security.scope_guard import ScopeGuard
from .security.tool_matrix import NFTABLES_REQUIRED_TOOLS
from .state import (
    AutomationPausedError,
    ControlStateStore,
    EmergencyStopActiveError,
    utc_now_iso,
)
from .storage.security_db import SecurityDB
from .task_planner import TaskPlanner
from .vbox_adapter import VirtualBoxAdapter
from .visual_engine import VisualEngine
from .window_manager import WindowManager

T = TypeVar("T")


def _summarize_response(result: Any, max_len: int = 380) -> str:
    """Create a concise, single-line human-readable preview of a tool response."""
    try:
        if isinstance(result, dict):
            if "returncode" in result and "stdout" in result:
                out = str(result.get("stdout") or "").replace("\r", "").replace("\n", " | ").strip()
                err = str(result.get("stderr") or "").replace("\r", "").replace("\n", " | ").strip()
                parts = [f"rc={result['returncode']}"]
                if out:
                    parts.append(out[:240])
                elif err:
                    parts.append(f"err={err[:200]}")
                return " | ".join(parts)[:max_len]
            # Strip raw binary image bytes from preview
            cleaned = {
                k: (f"<{len(v)} bytes>" if isinstance(v, (bytes, bytearray)) else v)
                for k, v in result.items()
                if k not in ("image_bytes", "content")
            }
            if "content" in result and isinstance(result["content"], str):
                cleaned["content"] = result["content"][:160].replace("\n", " ")
            return json.dumps(cleaned, ensure_ascii=False, default=str)[:max_len]
        if hasattr(result, "output_width") and hasattr(result, "sha256"):
            return f"image {result.output_width}x{result.output_height} {result.fmt} sha256={str(result.sha256)[:12]}"
        return str(result).replace("\n", " ")[:max_len]
    except Exception:
        return "<unserializable response>"


def _emit_stderr_event(tool_name: str, level: int, status: str, duration_ms: float, preview: str | None = None, error: str | None = None) -> None:
    """Emit a live one-line event to stderr (never touches MCP stdout JSON-RPC)."""
    if os.environ.get("KCU_QUIET_STDERR", "0") == "1":
        return
    try:
        ts = time.strftime("%H:%M:%S")
        tag = "OK" if status == "ok" else status.upper()
        detail = f" | {error}" if error else (f" | {preview}" if preview else "")
        print(f"[{ts}] [{tag}] L{level} {tool_name} ({duration_ms:.1f}ms){detail[:220]}", file=sys.stderr, flush=True)
    except Exception as exc:
        logging.getLogger(__name__).debug("Failed emitting stderr event: %s", exc)


class SessionManager:
    """Thread-safe facade coordinating VBox, GuestBridge, Permissions, Evidence, and Audit."""

    def __init__(
        self,
        config: AppConfig,
        *,
        vbox: VirtualBoxAdapter | None = None,
        guest: GuestBridge | None = None,
        state_store: ControlStateStore | None = None,
        audit: AuditLogger | None = None,
    ) -> None:
        self.config = config
        self.state = state_store or ControlStateStore(
            config.state_file, default_permission_level=config.default_permission_level
        )
        self.audit = audit or AuditLogger(
            config.audit_log_file,
            max_bytes=config.audit_max_bytes,
            backup_count=config.audit_backup_count,
        )
        self.vbox = vbox or VirtualBoxAdapter(config)
        self.guest = guest or GuestBridge(config)
        self.ops = GuestOperations(self.guest)
        self.screenshots = ScreenshotEngine(config, self.vbox)
        self.inputs = InputController(config, self.vbox, self.guest, self.state)
        self.windows = WindowManager(self.guest)
        self.permissions = PermissionManager(
            self.state,
            active_window_fn=self.windows.get_active_window,
            resolve_guest_path_fn=self.ops.resolve_path,
        )
        self.evidence = EvidenceManager(config.data_path / "evidence")
        self.planner = TaskPlanner(config.data_path / "tasks", self.evidence)
        self.visual = VisualEngine(self.screenshots, self.windows)
        self.recovery = ErrorRecoveryController(
            self.state, self.vbox, self.guest, self.windows, self.evidence
        )
        # v2.0 Proof-Driven Security Engine (Zero-LLM Core)
        scope_file = (
            Path(config.config_path).parent / "scope.json"
            if config.config_path
            else Path("config/scope.json")
        )
        self.scope = ScopeGuard(scope_file)
        self.security_db = SecurityDB(config.data_path / "security.db")
        self.pipeline = SecurityPipeline(
            guest=self.guest,
            db=self.security_db,
            scope=self.scope,
            bundles_root=config.data_path / "poc_bundles",
            screenshot_fn=lambda: self.screenshots.capture(fmt="png", max_width=1440),
        )
        self.advisor = ToolAdvisor(self.guest, self.security_db, self.scope)
        self.team = EngineeringTeamEngine(
            db=self.security_db,
            scope=self.scope,
            advisor=self.advisor,
            pipeline=self.pipeline,
            reports_dir=config.data_path / "reports",
        )
        self._action_lock = threading.RLock()
        self._target_vm = config.vm_name or config.vm_uuid

    def execute_guarded(
        self,
        tool_name: str,
        params: dict[str, Any],
        fn: Callable[[], T],
        *,
        approval_id: str | None = None,
        requires_unpaused: bool = False,
        is_input_action: bool = False,
        auth_params: dict[str, Any] | None = None,
    ) -> tuple[T, dict[str, Any]]:
        """Enforce E-Stop, Pause, Permissions, and Audit Logging around every tool call."""
        t0 = time.perf_counter()

        # Restrict guest-to-host file transfers strictly to the dedicated downloads directory
        # (resolving symlinks and ..) and also refuse protected host control files.
        if tool_name == "kali_copy_from":
            raw_host = str(params.get("host_path") or "").strip()
            downloads_dir = (self.config.data_path / "downloads").resolve(strict=False)
            if not raw_host:
                dur = (time.perf_counter() - t0) * 1000.0
                msg = f"Blocked kali_copy_from: empty host_path (must be inside downloads dir {downloads_dir})"
                self.audit.log(
                    tool_name=tool_name,
                    target_vm=self._target_vm,
                    permission_level=4,
                    approval_status="blocked_by_policy",
                    parameters=params,
                    result="blocked",
                    duration_ms=dur,
                    error=msg,
                )
                _emit_stderr_event(tool_name, 4, "blocked", dur, error=msg)
                raise ValueError(msg)
            dst = Path(raw_host).expanduser().resolve(strict=False)
            protected_files = {
                self.config.state_file.resolve(strict=False),
                self.config.state_file.with_suffix(".lock").resolve(strict=False),
                self.config.audit_log_file.resolve(strict=False),
                self.scope.scope_path.resolve(strict=False),
            }
            if self.config.config_path:
                protected_files.add(Path(self.config.config_path).resolve(strict=False))
            protected_dirs = {
                (self.config.data_path / "keys").resolve(strict=False),
            }
            is_protected = (
                dst in protected_files
                or any(dst == d or d in dst.parents for d in protected_dirs)
                or dst.name in ("state.json", "scope.json", "config.json", "audit.jsonl")
            )
            outside_downloads = downloads_dir not in dst.parents
            if is_protected or outside_downloads:
                dur = (time.perf_counter() - t0) * 1000.0
                if is_protected:
                    msg = f"Blocked kali_copy_from to protected host control path: {dst}"
                else:
                    msg = f"Blocked kali_copy_from: destination '{dst}' is outside dedicated downloads directory '{downloads_dir}'"
                self.audit.log(
                    tool_name=tool_name,
                    target_vm=self._target_vm,
                    permission_level=4,
                    approval_status="blocked_by_policy",
                    parameters=params,
                    result="blocked",
                    duration_ms=dur,
                    error=msg,
                )
                _emit_stderr_event(tool_name, 4, "blocked", dur, error=msg)
                raise ValueError(msg)

        # Restrict host-to-guest file transfers strictly to the dedicated uploads directory
        # (resolving symlinks and ..) to prevent exfiltrating arbitrary host files/secrets.
        if tool_name == "kali_copy_to":
            raw_host = str(params.get("host_path") or "").strip()
            uploads_dir = (self.config.data_path / "uploads").resolve(strict=False)
            if not raw_host:
                dur = (time.perf_counter() - t0) * 1000.0
                msg = f"Blocked kali_copy_to: empty host_path (must be inside uploads dir {uploads_dir})"
                self.audit.log(
                    tool_name=tool_name,
                    target_vm=self._target_vm,
                    permission_level=4,
                    approval_status="blocked_by_policy",
                    parameters=params,
                    result="blocked",
                    duration_ms=dur,
                    error=msg,
                )
                _emit_stderr_event(tool_name, 4, "blocked", dur, error=msg)
                raise ValueError(msg)
            src = Path(raw_host).expanduser().resolve(strict=False)
            protected_files = {
                self.config.state_file.resolve(strict=False),
                self.config.state_file.with_suffix(".lock").resolve(strict=False),
                self.config.audit_log_file.resolve(strict=False),
                self.scope.scope_path.resolve(strict=False),
            }
            if self.config.config_path:
                protected_files.add(Path(self.config.config_path).resolve(strict=False))
            protected_dirs = {
                (self.config.data_path / "keys").resolve(strict=False),
            }
            is_protected = (
                src in protected_files
                or any(src == d or d in src.parents for d in protected_dirs)
                or src.name in ("state.json", "scope.json", "config.json", "audit.jsonl")
            )
            outside_uploads = uploads_dir not in src.parents
            if is_protected or outside_uploads:
                dur = (time.perf_counter() - t0) * 1000.0
                msg = (
                    f"Blocked kali_copy_to from protected host control path: {src}"
                    if is_protected
                    else f"Blocked kali_copy_to: source '{src}' is outside dedicated uploads directory '{uploads_dir}'"
                )
                self.audit.log(
                    tool_name=tool_name,
                    target_vm=self._target_vm,
                    permission_level=4,
                    approval_status="blocked_by_policy",
                    parameters=params,
                    result="blocked",
                    duration_ms=dur,
                    error=msg,
                )
                _emit_stderr_event(tool_name, 4, "blocked", dur, error=msg)
                raise ValueError(msg)

        # Scope pre-filter runs BEFORE permission evaluation so out-of-scope commands
        # are rejected immediately without minting human approval requests.
        if self.scope.enabled and tool_name in ("kali_execute_command", "kali_run_batch"):
            cmds: list[str] = []
            if tool_name == "kali_execute_command":
                cmds.append(str(params.get("command", "")))
            elif tool_name == "kali_run_batch":
                for st in params.get("steps") or []:
                    if isinstance(st, dict) and str(st.get("type", "")).lower() == "command":
                        cmds.append(str(st.get("command", "")))
            for cmd_s in cmds:
                s_chk = self.scope.check_command(cmd_s)
                if not s_chk.allowed:
                    dur = (time.perf_counter() - t0) * 1000.0
                    msg = f"Hard Scope Guard blocked out-of-scope target: {s_chk.reason}"
                    self.audit.log(
                        tool_name=tool_name,
                        target_vm=self._target_vm,
                        permission_level=4,
                        approval_status="blocked_by_scope",
                        parameters=params,
                        result="blocked",
                        duration_ms=dur,
                        error=msg,
                    )
                    _emit_stderr_event(tool_name, 4, "blocked", dur, error=msg)
                    raise ValueError(msg)

        eval_params = auth_params if auth_params is not None else params
        decision = self.permissions.evaluate(tool_name, eval_params, approval_id=approval_id)

        if not decision.allowed:
            dur = (time.perf_counter() - t0) * 1000.0
            self.audit.log(
                tool_name=tool_name,
                target_vm=self._target_vm,
                permission_level=decision.required_level,
                approval_status=decision.approval_status,
                parameters=params,
                result="blocked",
                duration_ms=dur,
                error=decision.reason,
            )
            self.security_db.record_tool_metric(tool_name, result="blocked", duration_ms=dur)
            _emit_stderr_event(tool_name, decision.required_level, "blocked", dur, error=decision.reason)
            raise PermissionDeniedError(decision)

        # Verify root-managed guest nftables egress boundary BEFORE any exec/traffic/input tool runs
        # (regex pre-filter above is defense-in-depth only; nftables in guest is the boundary)
        if self.scope.enabled and tool_name in NFTABLES_REQUIRED_TOOLS:
            nft_ok, nft_msg = self.scope.ensure_guest_nftables(self.guest)
            if not nft_ok:
                dur = (time.perf_counter() - t0) * 1000.0
                msg = f"Hard Scope Guard failed to enforce guest nftables: {nft_msg}"
                self.audit.log(
                    tool_name=tool_name,
                    target_vm=self._target_vm,
                    permission_level=decision.required_level,
                    approval_status="blocked_by_scope",
                    parameters=params,
                    result="blocked",
                    duration_ms=dur,
                    error=msg,
                )
                _emit_stderr_event(tool_name, decision.required_level, "blocked", dur, error=msg)
                raise ValueError(msg)

        if is_input_action or requires_unpaused:
            try:
                self.state.assert_can_act(require_unpaused=True)
            except (EmergencyStopActiveError, AutomationPausedError) as exc:
                dur = (time.perf_counter() - t0) * 1000.0
                self.audit.log(
                    tool_name=tool_name,
                    target_vm=self._target_vm,
                    permission_level=decision.required_level,
                    approval_status="blocked_by_state",
                    parameters=params,
                    result="blocked",
                    duration_ms=dur,
                    error=str(exc),
                )
                _emit_stderr_event(tool_name, decision.required_level, "blocked", dur, error=str(exc))
                raise

        try:
            with self._action_lock:
                if is_input_action:
                    self.state.record_telemetry(active_task=tool_name)
                result = fn()
        except Exception as exc:
            dur = (time.perf_counter() - t0) * 1000.0
            self.state.record_telemetry(active_task=None, last_error=str(exc)[:300])
            self.audit.log(
                tool_name=tool_name,
                target_vm=self._target_vm,
                permission_level=decision.required_level,
                approval_status=decision.approval_status,
                parameters=params,
                result="error",
                duration_ms=dur,
                error=str(exc),
            )
            self.security_db.record_tool_metric(tool_name, result="error", duration_ms=dur)
            _emit_stderr_event(tool_name, decision.required_level, "error", dur, error=str(exc))
            raise

        dur = (time.perf_counter() - t0) * 1000.0
        preview = _summarize_response(result)
        updates: dict[str, Any] = {"active_task": None, "last_error": None}
        if is_input_action:
            updates["last_action_at"] = utc_now_iso()
            updates["last_action_tool"] = tool_name
        if tool_name == "kali_screenshot":
            updates["last_screenshot_at"] = utc_now_iso()
        self.state.record_telemetry(**updates)
        self.audit.log(
            tool_name=tool_name,
            target_vm=self._target_vm,
            permission_level=decision.required_level,
            approval_status=decision.approval_status,
            parameters=params,
            response_preview=preview,
            result="ok",
            duration_ms=dur,
        )
        self.security_db.record_tool_metric(tool_name, result="ok", duration_ms=dur)
        _emit_stderr_event(tool_name, decision.required_level, "ok", dur, preview=preview)
        meta = {
            "tool": tool_name,
            "permission_level": decision.required_level,
            "approval_status": decision.approval_status,
            "duration_ms": round(dur, 2),
        }
        return result, meta

    def get_health_status(self) -> dict[str, Any]:
        connected = False
        vm_state = "unreachable"
        try:
            info = self.vbox.get_vm_info()
            vm_state = info.state
            connected = info.state == "running"
            self._target_vm = info.name
            vm_dict: dict[str, Any] = {
                "name": info.name,
                "uuid": info.uuid,
                "state": info.state,
                "session_name": info.session_name,
                "guest_additions_run_level": info.guest_additions_run_level,
                "guest_additions_version": info.guest_additions_version,
                "os_type": info.os_type,
                "memory_mb": info.memory_mb,
                "cpus": info.cpus,
            }
        except Exception as exc:
            vm_dict = {"error": str(exc), "state": "unreachable"}

        guest_summary = self.guest.status_summary()
        ctrl = self.state.record_telemetry(
            vm_state=vm_state,
            session_connected=connected,
            guest_bridge_ready=bool(guest_summary["ready"]),
        )
        return {
            "vm": vm_dict,
            "guest_bridge": guest_summary,
            "control": {
                "emergency_stop": ctrl.emergency_stop,
                "emergency_stop_reason": ctrl.emergency_stop_reason,
                "emergency_stop_at": ctrl.emergency_stop_at,
                "paused": ctrl.paused,
                "pause_reason": ctrl.pause_reason,
                "permission_level": ctrl.permission_level,
                "active_task": ctrl.active_task,
                "last_action_at": ctrl.last_action_at,
                "last_action_tool": ctrl.last_action_tool,
                "last_screenshot_at": ctrl.last_screenshot_at,
                "last_error": ctrl.last_error,
                "pending_approvals_count": sum(
                    1 for a in ctrl.pending_approvals.values() if a.status == "pending"
                ),
            },
        }

    def trigger_emergency_stop(self, reason: str, triggered_by: str = "mcp") -> dict[str, Any]:
        ctrl = self.state.trigger_emergency_stop(reason=reason, triggered_by=triggered_by)
        try:
            self.vbox.release_all_keys()
        except Exception as exc:
            logging.getLogger(__name__).debug("Failed releasing VM keys during E-Stop: %s", exc)
        self.audit.log(
            tool_name="kali_emergency_stop",
            target_vm=self._target_vm,
            permission_level=1,
            approval_status="auto_approved",
            parameters={"reason": reason, "triggered_by": triggered_by},
            result="emergency_stop_engaged",
            event_type="emergency_stop",
        )
        return {
            "emergency_stop": ctrl.emergency_stop,
            "reason": ctrl.emergency_stop_reason,
            "triggered_at": ctrl.emergency_stop_at,
            "triggered_by": ctrl.emergency_stop_by,
            "manual_reset_required": True,
            "vm_shut_down": False,
        }

    def reconnect(self) -> dict[str, Any]:
        info = self.vbox.connect()
        self._target_vm = info.name
        self.state.record_telemetry(vm_state=info.state, session_connected=(info.state == "running"))
        return {
            "reconnected": True,
            "vm_name": info.name,
            "vm_uuid": info.uuid,
            "state": info.state,
            "session_name": info.session_name,
            "guest_additions_run_level": info.guest_additions_run_level,
        }

    def close(self) -> None:
        try:
            self.security_db.close()
        except Exception as exc:
            logging.getLogger(__name__).debug("Failed closing security_db: %s", exc)
        self.vbox.close()
