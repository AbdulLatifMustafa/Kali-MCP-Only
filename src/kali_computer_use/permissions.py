"""Permission system implementing Levels 1-4 and destructive operation detection."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass
from typing import Any

from .state import ControlStateStore, compute_params_sha256

LEVEL_NAMES = {
    1: "Read Only",
    2: "Desktop Interaction",
    3: "Command Execution",
    4: "Sensitive Operations",
}

# Static minimum permission level per tool
TOOL_LEVELS: dict[str, int] = {
    # Level 1 — Read Only
    "kali_screenshot": 1,
    "kali_get_screen_info": 1,
    "kali_get_active_window": 1,
    "kali_list_windows": 1,
    "kali_session_status": 1,
    "kali_get_audit_log": 1,
    "kali_emergency_stop": 1,  # Always allowed regardless of permission level!
    "kali_list_directory": 1,
    "kali_read_file": 1,
    "kali_search_files": 1,
    "kali_file_info": 1,
    "kali_get_system_info": 1,
    "kali_list_processes": 1,
    "kali_network_info": 1,
    "kali_service_status": 1,
    "kali_wait_for_screen_change": 1,
    # v1.3.0 — Autonomous Task Planning, Visual Intelligence, Evidence & Safe Recovery
    "kali_task_create": 1,
    "kali_task_status": 1,
    "kali_task_update_step": 1,
    "kali_task_resume": 1,
    "kali_task_list": 1,
    "kali_visual_inspect": 1,
    "kali_verify_action": 1,
    "kali_diagnose_and_recover": 1,
    "kali_evidence_record": 1,
    "kali_evidence_summary": 1,
    # Level 2 — Desktop Interaction
    "kali_mouse_move": 2,
    "kali_mouse_click": 2,
    "kali_mouse_double_click": 2,
    "kali_mouse_scroll": 2,
    "kali_mouse_drag": 2,
    "kali_type_text": 2,
    "kali_press_key": 2,
    "kali_hotkey": 2,
    "kali_open_application": 2,
    "kali_focus_window": 2,
    "kali_close_window": 2,
    "kali_session_reconnect": 2,
    # Level 3 — Standard Command & File Operations (escalated to Level 4 if sensitive/destructive)
    "kali_execute_command": 3,
    "kali_write_file": 3,
    "kali_copy_from": 3,
    "kali_copy_to": 3,
    "kali_record_screen": 3,
    "kali_run_batch": 3,
    # v2.0 — Proof-Driven Security Verification, Scope Guard, SQLite DB & Inference (8 new -> 52 total)
    "kali_scope_status": 1,
    "kali_scope_apply": 4,
    "kali_parsed_scan": 3,
    "kali_verify_finding": 3,
    "kali_finding_list": 1,
    "kali_attack_graph": 1,
    "kali_retest_finding": 3,
    "kali_export_report": 1,
    # v2.1 — Tool Intelligence & Engineering Guidance
    "kali_tool_catalog": 1,
    "kali_recommend_tools": 1,
    "kali_engineering_brief": 1,
    # v2.2 — AI-Learning Engineering Team Orchestration (3 new -> 58 total)
    "kali_learn_feedback": 1,
    "kali_team_status": 1,
    "kali_team_run": 3,
}

# Sensitive system paths where writing always requires explicit Level 4 human approval
_SENSITIVE_WRITE_PREFIXES = (
    "/etc/",
    "/boot/",
    "/usr/",
    "/lib/",
    "/lib64/",
    "/sbin/",
    "/bin/",
    "/root/.ssh/",
    "/var/spool/cron/",
)

# Patterns indicating Level 4 sensitive / destructive / irreversible operations.
# Routine read-only queries (e.g. `apt update/search/list`, `systemctl status`, `sudo -l`) stay Level 3.
_SENSITIVE_COMMAND_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|[;&|`\n]|\$\()\s*(?:sudo\s+)?(?:/usr/bin/|/bin/)?rm\s+"), "file deletion (rm)"),
    (re.compile(r"(?:^|[;&|`\n]|\$\()\s*(?:sudo\s+)?(?:/usr/bin/|/bin/)?(?:rmdir|shred|unlink)(?=\s|$)"), "file deletion"),
    (re.compile(r"\bfind\b[^\n;&|]*\s-delete\b"), "file deletion (find -delete)"),
    (re.compile(r"\b(?:ba|z)?sh\s+-[a-z]*c\s+[\"']?(?:[^\n\"']*\s)?(?:/usr/bin/|/bin/)?rm\s+"), "wrapped shell deletion (sh -c rm)"),
    (re.compile(r"\b(mkfs|fdisk|parted|dd\s+if=|wipefs)\b"), "disk/filesystem modification"),
    (re.compile(r"\b(apt|apt-get|dpkg|pip|pip3|npm|snap)\s+(install|remove|purge|upgrade|full-upgrade|dist-upgrade|autoremove|update)\b"), "package management"),
    (re.compile(r"\b(chmod|chown|chgrp|setfacl|usermod|useradd|userdel|groupmod|passwd|visudo)\b"), "permission or account change"),
    # Firewall/network changes are Level 4; read-only inspection (`iptables -L`, `ufw status`,
    # `nft list ruleset`, `firewall-cmd --list-all`) stays Level 3 and must not create false approvals.
    (re.compile(
        r"\b(?:"
        r"iptables\b[^\n|;&]*(?:\s(?-i:-[FX])\b|\s--(?:flush|delete-chain)\b|\s(?-i:-P)\s+\w+\s+(?:DROP|ACCEPT|REJECT)\b|\s(?-i:-[ADIRN])\b|\s--(?:append|delete|insert|replace|new-chain)\b)|"
        r"nft\b[^\n|;&]*(?:\s(?:flush|delete|add|insert|replace|create|destroy)\b|\s(?:-f|--file)\b)|"
        r"ufw\s+(?:disable|enable|allow|deny|reject|limit|delete|insert|reset|reload)\b|"
        r"firewall-cmd\b[^\n|;&]*(?:--(?:add|remove|panic|set|change)\b|--(?:reload|complete-reload)\b)|"
        r"ip\s+link\s+set\b|ip\s+route\s+(?:add|del|delete|replace)\b|nmcli\s+con(?:nection)?\s+(?:mod|modify|del|delete|add|up|down)\b"
        r")",
        re.I,
    ), "firewall/network configuration"),
    (re.compile(r"\b(systemctl|service)\s+(enable|disable|stop|restart|mask|reload)\b"), "system service modification"),
    (re.compile(r"(?:^|[;&|`\n]|\$\()\s*(?:sudo\s+)?(?:/usr/sbin/|/sbin/)?(?:shutdown|reboot|poweroff|halt|init\s+[06])(?=\s|$|[;&|`)\n])"), "VM power/reboot action"),
    (re.compile(r"\bsudo\b(?!\s+(-l|-n\s+true|-v|--list)\b)"), "privilege escalation (sudo)"),
    (re.compile(r"\b(crontab\s+-[er]|sysctl\s+-w)\b"), "system configuration modification"),
    (re.compile(r"\btee\s+/etc/|>\s*/etc/"), "writing to /etc/"),
    (re.compile(r"\bcurl\b.*\|\s*(sh|bash)|\bwget\b.*\|\s*(sh|bash)"), "remote script execution"),
]

# Dangerous application launch patterns (exact command name)
_SENSITIVE_APP_RE = re.compile(
    r"^(sudo|pkexec|gparted|visudo|passwd|iptables|ufw)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class PermissionDecision:
    allowed: bool
    required_level: int
    current_level: int
    approval_status: str  # auto_approved | human_approved | approval_required | denied
    reason: str
    approval_id: str | None = None


class PermissionDeniedError(PermissionError):
    """Raised when an operation is blocked by the permission manager."""

    def __init__(self, decision: PermissionDecision) -> None:
        super().__init__(decision.reason)
        self.decision = decision


def classify_command(command: str) -> tuple[int, str | None]:
    """Return (required_level, sensitive_reason) for a shell command."""
    for pattern, reason in _SENSITIVE_COMMAND_PATTERNS:
        if pattern.search(command):
            return 4, reason
    return 3, None


def classify_write_path(path: str) -> tuple[int, str | None]:
    """Return (required_level, sensitive_reason) for a guest filesystem write (traversal-safe)."""
    raw = path.replace("\\", "/").strip()
    norm = posixpath.normpath(raw) if raw.startswith("/") else raw
    for prefix in _SENSITIVE_WRITE_PREFIXES:
        if norm.startswith(prefix) or norm == prefix.rstrip("/"):
            return 4, f"write to sensitive system path ({prefix})"
    return 3, None


class PermissionManager:
    """Enforces Levels 1-4 and explicit human approval gates."""

    def __init__(self, state_store: ControlStateStore) -> None:
        self.state_store = state_store

    def evaluate(
        self,
        tool_name: str,
        params: dict[str, Any] | None = None,
        approval_id: str | None = None,
    ) -> PermissionDecision:
        params = params or {}
        state = self.state_store.read()
        current_level = state.permission_level

        # Emergency stop is ALWAYS permitted
        if tool_name == "kali_emergency_stop":
            return PermissionDecision(
                allowed=True,
                required_level=1,
                current_level=current_level,
                approval_status="auto_approved",
                reason="Emergency stop is always allowed",
            )

        required_level = TOOL_LEVELS.get(tool_name, 4)
        sensitive_reason: str | None = None

        if tool_name == "kali_execute_command":
            cmd = str(params.get("command", ""))
            required_level, sensitive_reason = classify_command(cmd)
        elif tool_name == "kali_write_file":
            target_path = str(params.get("path", ""))
            required_level, sensitive_reason = classify_write_path(target_path)
        elif tool_name == "kali_copy_to":
            target_path = str(params.get("guest_path", ""))
            required_level, sensitive_reason = classify_write_path(target_path)
        elif tool_name == "kali_run_batch":
            for step in params.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                stype = str(step.get("type", "")).lower()
                if stype == "command":
                    lvl, reason = classify_command(str(step.get("command", "")))
                    if lvl == 4:
                        required_level, sensitive_reason = 4, f"batch command: {reason}"
                        break
                elif stype == "open_app":
                    app = str(step.get("application", "")).strip()
                    app_base = app.rsplit("/", 1)[-1]
                    if _SENSITIVE_APP_RE.match(app_base):
                        required_level, sensitive_reason = 4, f"batch sensitive application launch ({app})"
                        break
        elif tool_name == "kali_open_application":
            app = str(params.get("application", "")).strip()
            app_base = app.rsplit("/", 1)[-1]
            if _SENSITIVE_APP_RE.match(app_base):
                required_level = 4
                sensitive_reason = f"sensitive application launch ({app})"

        params_hash = compute_params_sha256(params)

        # Check explicit one-time human approval token bound to tool_name + canonical full parameters
        if approval_id and self.state_store.consume_approval(
            approval_id, tool_name, params_sha256=params_hash
        ):
            return PermissionDecision(
                allowed=True,
                required_level=required_level,
                current_level=current_level,
                approval_status="human_approved",
                reason=f"Approved via CLI token {approval_id}",
                approval_id=approval_id,
            )

        # Level 1 & Level 2 allowed automatically if current_level >= required_level
        if required_level <= 2:
            if current_level >= required_level:
                return PermissionDecision(
                    allowed=True,
                    required_level=required_level,
                    current_level=current_level,
                    approval_status="auto_approved",
                    reason=f"Allowed under Level {current_level} ({LEVEL_NAMES[current_level]})",
                )
            return PermissionDecision(
                allowed=False,
                required_level=required_level,
                current_level=current_level,
                approval_status="denied",
                reason=(
                    f"Tool '{tool_name}' requires Level {required_level} ({LEVEL_NAMES[required_level]}), "
                    f"but current permission level is Level {current_level} ({LEVEL_NAMES[current_level]})."
                ),
            )

        # Level 3: allowed automatically ONLY if user raised level to >= 3, otherwise create approval request
        if required_level == 3:
            if current_level >= 3:
                return PermissionDecision(
                    allowed=True,
                    required_level=3,
                    current_level=current_level,
                    approval_status="auto_approved",
                    reason=f"Command execution allowed under Level {current_level}",
                )
            summary = f"{tool_name}: {str(params.get('command', ''))[:200]}"
            req = self.state_store.create_approval_request(
                tool_name=tool_name,
                permission_level=3,
                reason="Command execution requires explicit human approval at Level 2",
                summary=summary,
                params_sha256=params_hash,
            )
            return PermissionDecision(
                allowed=False,
                required_level=3,
                current_level=current_level,
                approval_status="approval_required",
                reason=(
                    f"Permission Level 3 (Command Execution) requires approval. "
                    f"Approve request '{req.approval_id}' via monitor.cmd or approve.cmd and retry with approval_id='{req.approval_id}', "
                    f"or raise permission level to 3 via monitor.cmd or 'python -m kali_computer_use level 3'."
                ),
                approval_id=req.approval_id,
            )

        # Level 4: ALWAYS requires explicit one-time human approval token
        summary = f"{tool_name}: {str(params.get('command') or params.get('application') or params)[:200]}"
        detail = sensitive_reason or "sensitive/irreversible operation"
        req = self.state_store.create_approval_request(
            tool_name=tool_name,
            permission_level=4,
            reason=f"Level 4 ({LEVEL_NAMES[4]}): {detail}",
            summary=summary,
            params_sha256=params_hash,
        )
        return PermissionDecision(
            allowed=False,
            required_level=4,
            current_level=current_level,
            approval_status="approval_required",
            reason=(
                f"Blocked Level 4 sensitive operation ({detail}). "
                f"Explicit human approval required via monitor.cmd or approve.cmd: approval_id='{req.approval_id}'. "
                f"Once approved, retry with approval_id='{req.approval_id}'."
            ),
            approval_id=req.approval_id,
        )
