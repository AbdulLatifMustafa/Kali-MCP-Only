"""Process-safe shared control state for Emergency Stop, Pause, Permissions, and Approvals.

All three components (MCP server, Windows Dashboard, CLI emergency stop) read and write
the same atomic JSON state file so Emergency Stop takes effect immediately even if
Antigravity or the MCP server becomes unresponsive.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

if os.name == "nt":
    import msvcrt
else:
    import fcntl


_FORBIDDEN_CONTROL_ACTORS = frozenset({
    "mcp", "ai", "agent", "llm", "mcp_client", "assistant", "model",
})


def _assert_human_actor(actor: str, action: str) -> None:
    if (actor or "").strip().lower() in _FORBIDDEN_CONTROL_ACTORS:
        raise PermissionError(
            f"Actor '{actor}' is not permitted to perform control action '{action}'; "
            "human operator approval via local CLI/monitor is required."
        )


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def compute_params_sha256(params: dict[str, Any] | None) -> str:
    """Return canonical SHA-256 hex digest binding approvals to exact parameters."""
    canonical = json.dumps(
        params or {},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class PendingApproval(BaseModel):
    approval_id: str
    tool_name: str
    permission_level: int
    reason: str
    summary: str
    created_at: str
    expires_at: float
    params_sha256: str = ""
    status: str = "pending"  # pending | approved | denied | expired
    decided_at: str | None = None
    decided_by: str | None = None


class ControlStateData(BaseModel):
    emergency_stop: bool = False
    emergency_stop_reason: str = ""
    emergency_stop_at: str | None = None
    emergency_stop_by: str | None = None
    paused: bool = False
    pause_reason: str = ""
    paused_at: str | None = None
    permission_level: int = Field(default=2, ge=1, le=4)
    active_task: str | None = None
    last_action_at: str | None = None
    last_action_tool: str | None = None
    last_screenshot_at: str | None = None
    last_error: str | None = None
    vm_state: str = "unknown"
    session_connected: bool = False
    guest_bridge_ready: bool = False
    updated_at: str = Field(default_factory=utc_now_iso)
    pending_approvals: dict[str, PendingApproval] = Field(default_factory=dict)


class EmergencyStopActiveError(RuntimeError):
    """Raised whenever an action is attempted while Emergency Stop is engaged."""


class AutomationPausedError(RuntimeError):
    """Raised whenever an action is attempted while automation is paused."""


class ControlStateStore:
    """Thread-safe and inter-process-safe JSON state store with atomic replacement."""

    def __init__(self, state_file: Path, default_permission_level: int = 2) -> None:
        self.state_file = Path(state_file)
        self.lock_file = self.state_file.with_suffix(".lock")
        self.default_permission_level = default_permission_level
        self._thread_lock = threading.RLock()
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_initialized()

    @contextmanager
    def _locked(self) -> Iterator[None]:
        with self._thread_lock:
            self.lock_file.parent.mkdir(parents=True, exist_ok=True)
            with open(self.lock_file, "a+b") as fh:
                if fh.tell() == 0:
                    fh.write(b"\0")
                    fh.flush()
                if os.name == "nt":
                    fh.seek(0)
                    deadline = time.monotonic() + 5.0
                    while True:
                        try:
                            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise TimeoutError("Timed out acquiring state lock")
                            time.sleep(0.01)
                    try:
                        yield
                    finally:
                        fh.seek(0)
                        try:
                            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                        except OSError as exc:
                            logging.getLogger(__name__).debug("State lock unlock failed: %s", exc)
                else:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                    try:
                        yield
                    finally:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def _read_unlocked(self) -> ControlStateData:
        if not self.state_file.is_file():
            return ControlStateData(permission_level=self.default_permission_level)
        raw = self.state_file.read_text(encoding="utf-8")
        if not raw.strip():
            return ControlStateData(permission_level=self.default_permission_level)
        return ControlStateData.model_validate(json.loads(raw))

    def _write_unlocked(self, data: ControlStateData) -> None:
        data.updated_at = utc_now_iso()
        # Prune old decided/expired approvals (keep last 30)
        now = time.time()
        for app in data.pending_approvals.values():
            if app.status == "pending" and now > app.expires_at:
                app.status = "expired"
                app.decided_at = utc_now_iso()
        if len(data.pending_approvals) > 30:
            ordered = sorted(
                data.pending_approvals.items(),
                key=lambda kv: kv[1].created_at,
                reverse=True,
            )[:30]
            data.pending_approvals = dict(ordered)

        tmp_path = self.state_file.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
        payload = data.model_dump_json(indent=2)
        tmp_path.write_text(payload, encoding="utf-8")
        for attempt in range(5):
            try:
                os.replace(tmp_path, self.state_file)
                return
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.02 * (attempt + 1))

    def _ensure_initialized(self) -> None:
        with self._locked():
            if not self.state_file.is_file():
                self._write_unlocked(
                    ControlStateData(permission_level=self.default_permission_level)
                )

    def read(self) -> ControlStateData:
        with self._locked():
            return self._read_unlocked()

    def update(self, mutator) -> ControlStateData:
        with self._locked():
            data = self._read_unlocked()
            mutator(data)
            self._write_unlocked(data)
            return data

    def assert_can_act(self, require_unpaused: bool = True) -> None:
        state = self.read()
        if state.emergency_stop:
            raise EmergencyStopActiveError(
                f"Emergency stop is ACTIVE (since {state.emergency_stop_at or 'unknown'}): "
                f"{state.emergency_stop_reason or 'manual reset required'}"
            )
        if require_unpaused and state.paused:
            raise AutomationPausedError(
                f"Automation is PAUSED (since {state.paused_at or 'unknown'}): "
                f"{state.pause_reason or 'resume from dashboard'}"
            )

    def trigger_emergency_stop(self, reason: str, triggered_by: str = "user") -> ControlStateData:
        def _mutate(d: ControlStateData) -> None:
            d.emergency_stop = True
            d.emergency_stop_reason = reason or "Emergency stop triggered"
            d.emergency_stop_at = utc_now_iso()
            d.emergency_stop_by = triggered_by
            d.paused = True
            d.pause_reason = "Emergency stop engaged"
            d.paused_at = d.emergency_stop_at
            d.active_task = None
            # Deny all pending approvals immediately
            for app in d.pending_approvals.values():
                if app.status == "pending":
                    app.status = "denied"
                    app.decided_at = d.emergency_stop_at
                    app.decided_by = "emergency_stop"

        return self.update(_mutate)

    def reset_emergency_stop(self, reset_by: str = "dashboard") -> ControlStateData:
        """Manual reset only. Does NOT auto-resume if desired — clears estop and unpauses."""
        _assert_human_actor(reset_by, "reset_emergency_stop")

        def _mutate(d: ControlStateData) -> None:
            d.emergency_stop = False
            d.emergency_stop_reason = ""
            d.emergency_stop_at = None
            d.emergency_stop_by = None
            d.paused = False
            d.pause_reason = ""
            d.paused_at = None
            d.last_error = None

        return self.update(_mutate)

    def set_paused(self, paused: bool, reason: str = "", changed_by: str = "dashboard") -> ControlStateData:
        if not paused:
            _assert_human_actor(changed_by, "resume")

        def _mutate(d: ControlStateData) -> None:
            if not paused and d.emergency_stop:
                raise EmergencyStopActiveError(
                    "Cannot resume while emergency stop is active; manual reset required."
                )
            d.paused = paused
            d.pause_reason = reason if paused else ""
            d.paused_at = utc_now_iso() if paused else None

        return self.update(_mutate)

    def set_permission_level(self, level: int, changed_by: str = "dashboard") -> ControlStateData:
        _assert_human_actor(changed_by, "set_permission_level")
        if level not in (1, 2, 3, 4):
            raise ValueError("Permission level must be between 1 and 4")

        def _mutate(d: ControlStateData) -> None:
            d.permission_level = level

        return self.update(_mutate)

    def create_approval_request(
        self,
        tool_name: str,
        permission_level: int,
        reason: str,
        summary: str,
        ttl_sec: float = 300.0,
        params_sha256: str = "",
        params: dict[str, Any] | None = None,
    ) -> PendingApproval:
        bound_hash = params_sha256 or (compute_params_sha256(params) if params is not None else "")
        approval = PendingApproval(
            approval_id=secrets.token_hex(6),
            tool_name=tool_name,
            permission_level=permission_level,
            reason=reason,
            summary=summary[:2000],
            created_at=utc_now_iso(),
            expires_at=time.time() + ttl_sec,
            params_sha256=bound_hash,
        )

        def _mutate(d: ControlStateData) -> None:
            d.pending_approvals[approval.approval_id] = approval

        self.update(_mutate)
        return approval

    def decide_approval(self, approval_id: str, approve: bool, decided_by: str = "dashboard") -> PendingApproval:
        _assert_human_actor(decided_by, "decide_approval")
        result: list[PendingApproval] = []

        def _mutate(d: ControlStateData) -> None:
            app = d.pending_approvals.get(approval_id)
            if not app:
                raise KeyError(f"Unknown approval_id: {approval_id}")
            if app.status != "pending":
                raise ValueError(f"Approval {approval_id} is already {app.status}")
            if time.time() > app.expires_at:
                app.status = "expired"
                app.decided_at = utc_now_iso()
                raise ValueError(f"Approval {approval_id} has expired")
            app.status = "approved" if approve else "denied"
            app.decided_at = utc_now_iso()
            app.decided_by = decided_by
            result.append(app)

        self.update(_mutate)
        return result[0]

    def consume_approval(
        self,
        approval_id: str,
        tool_name: str,
        params_sha256: str | None = None,
        params: dict[str, Any] | None = None,
    ) -> bool:
        """Consume an approved token exactly once for the matching tool and canonical parameters."""
        if params_sha256 is not None:
            expected_hash = params_sha256
        elif params is not None:
            expected_hash = compute_params_sha256(params)
        else:
            # Fail closed: never consume without parameter binding
            return False

        ok = False

        def _mutate(d: ControlStateData) -> None:
            nonlocal ok
            app = d.pending_approvals.get(approval_id)
            if not app:
                return
            if app.tool_name != tool_name:
                return
            if not app.params_sha256 or not expected_hash:
                return
            if not hmac.compare_digest(app.params_sha256, expected_hash):
                return
            if app.status != "approved":
                return
            if time.time() > app.expires_at:
                app.status = "expired"
                return
            app.status = "used"
            app.decided_at = utc_now_iso()
            ok = True

        self.update(_mutate)
        return ok

    def record_telemetry(self, **kwargs: Any) -> ControlStateData:
        def _mutate(d: ControlStateData) -> None:
            for k, v in kwargs.items():
                if hasattr(d, k):
                    setattr(d, k, v)

        return self.update(_mutate)
