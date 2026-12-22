"""Intelligent Error Recovery Controller — safe, bounded, never bypasses E-Stop or permissions."""

from __future__ import annotations

from typing import Any

from .evidence_manager import EvidenceManager
from .guest_bridge import GuestBridge
from .state import ControlStateStore
from .vbox_adapter import VirtualBoxAdapter
from .window_manager import WindowManager


def classify_failure(error_text: str, diagnosis: str = "") -> str:
    """Classify an error or visual diagnosis into a structured recovery category."""
    low = (error_text + " " + diagnosis).lower()
    if "emergency_stop" in low or "emergency stop" in low:
        return "emergency_stop"
    if "permission_denied" in low or "approval_required" in low or "approval" in low:
        return "permission_denied"
    if "unexpected_window" in low:
        return "unexpected_window"
    if "screen_locked" in low or "screensaver" in low:
        return "screen_locked"
    if "timeout" in low or "timed out" in low:
        return "timeout"
    if "not running" in low or "unreachable" in low or "disconnect" in low or "session" in low:
        return "session_disconnected"
    if "crash" in low or "segfault" in low or "not found" in low or "no such" in low:
        return "app_crash"
    if "network" in low or "temporary failure in name" in low or "unreachable" in low:
        return "network_interruption"
    if "no_visual_change" in low or "failed click" in low:
        return "no_visual_change"
    return "unknown"


class ErrorRecoveryController:
    """Performs safe, non-destructive recovery actions and records structured error reports."""

    def __init__(
        self,
        state: ControlStateStore,
        vbox: VirtualBoxAdapter,
        guest: GuestBridge,
        windows: WindowManager,
        evidence: EvidenceManager,
    ) -> None:
        self.state = state
        self.vbox = vbox
        self.guest = guest
        self.windows = windows
        self.evidence = evidence

    def diagnose_and_recover(
        self,
        *,
        error_text: str,
        diagnosis: str = "",
        expected_window: str | None = None,
        task_id: str | None = None,
        idempotent: bool = True,
        attempt_recovery: bool = True,
    ) -> dict[str, Any]:
        category = classify_failure(error_text, diagnosis)
        actions_taken: list[str] = []
        recovered = False
        safe_to_retry = False
        recommendation = ""

        # Never bypass Emergency Stop or Permission Gates!
        ctrl = self.state.read()
        if ctrl.emergency_stop or category == "emergency_stop":
            category = "emergency_stop"
            recommendation = "Emergency Stop is active. Do NOT retry. Manual reset required via monitor.cmd or reset_estop.cmd."
        elif category == "permission_denied":
            recommendation = "Operation requires human approval via monitor.cmd or approve.cmd. Do NOT bypass."
        elif category == "screen_locked":
            recommendation = "Kali screen is locked (xfce4-screensaver). Unlock the VM before continuing GUI actions."
        elif category == "session_disconnected" and attempt_recovery:
            try:
                info = self.vbox.connect()
                actions_taken.append(f"reconnected_vbox_session(state={info.state})")
                recovered = info.state == "running"
                safe_to_retry = recovered and idempotent
                recommendation = "Session reconnected." if recovered else f"VM is in state '{info.state}'."
            except Exception as exc:
                actions_taken.append(f"reconnect_failed:{exc}")
                recommendation = "Reconnect failed; verify VM is powered on."
        elif category == "unexpected_window" and expected_window and attempt_recovery:
            try:
                self.windows.focus_window(expected_window)
                active = self.windows.get_active_window()
                actions_taken.append(f"refocused_window({expected_window})")
                needle = expected_window.lower()
                title = str(active.get("title") or "").lower()
                proc = str(active.get("process") or "").lower()
                recovered = (needle in title) or (needle in proc)
                safe_to_retry = recovered and idempotent
                recommendation = (
                    f"Refocused '{expected_window}'."
                    if recovered
                    else f"Expected window '{expected_window}' not active (current: {active.get('title')})."
                )
            except Exception as exc:
                actions_taken.append(f"refocus_failed:{exc}")
                recommendation = "Could not refocus expected window; verify application is still open."
        elif category == "network_interruption":
            if self.guest.is_configured():
                res = self.guest.run_shell("ip -brief addr; ip route | head -n 5", timeout_sec=10.0)
                actions_taken.append("checked_guest_network")
                recommendation = f"Network diagnostics: {res.stdout.strip()[:300]}"
            safe_to_retry = idempotent
        elif category == "timeout":
            safe_to_retry = False  # Always inspect prior outcome before retrying timed-out ops!
            recommendation = (
                "Operation timed out. Inspect screen/file/process state before retrying "
                "(do NOT blindly repeat non-idempotent actions)."
            )
        elif category == "no_visual_change":
            safe_to_retry = idempotent
            recommendation = (
                "UI did not visibly change. Capture a fresh screenshot, confirm element coordinates "
                "and active window focus, then try an alternate interaction method (e.g. hotkey or GuestControl)."
            )
        elif category == "app_crash":
            safe_to_retry = False
            recommendation = "Application appears closed or crashed. Re-launch cleanly only after checking saved state."
        else:
            safe_to_retry = False
            recommendation = "Capture a screenshot and inspect logs before deciding next step."

        report: dict[str, Any] = {
            "category": category,
            "error_text": error_text,
            "diagnosis": diagnosis,
            "idempotent": idempotent,
            "actions_taken": actions_taken,
            "recovered": recovered,
            "safe_to_retry": safe_to_retry,
            "recommendation": recommendation,
        }

        if task_id:
            ev = self.evidence.record_json(
                task_id,
                kind="error",
                label=f"recovery_{category}",
                payload=report,
                note=recommendation,
            )
            report["evidence_ref"] = ev["relative_path"]

        return report
