"""Authoritative capability matrix for all 58 MCP tools.

Documents for every tool:
- minimum static permission level (must match permissions.TOOL_LEVELS)
- whether it can execute commands/apps (directly or indirectly via GUI input)
- whether it can write files/state (guest, host, or SQLite)
- whether it reads files/state/screen
- whether it can send network traffic
- whether ScopeGuard's read-only nftables verification is required before running
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ToolCapability:
    name: str
    level: int
    executes: bool
    writes: bool
    reads: bool
    sends_traffic: bool
    requires_nftables: bool
    notes: str = ""


_CAPABILITIES: tuple[ToolCapability, ...] = (
    # Level 1 — Read Only / Local Planning / Evidence
    ToolCapability("kali_screenshot", 1, False, True, True, False, False, "Saves latest frame to data/last_screenshot.png"),
    ToolCapability("kali_get_screen_info", 1, False, False, True, False, False, "Reads VirtualBox display metadata"),
    ToolCapability("kali_get_active_window", 1, False, False, True, False, False, "Reads active X11 window via xdotool"),
    ToolCapability("kali_list_windows", 1, False, False, True, False, False, "Lists visible X11 windows via wmctrl/xdotool"),
    ToolCapability("kali_session_status", 1, False, True, True, False, False, "Reads VM/control status; updates telemetry"),
    ToolCapability("kali_get_audit_log", 1, False, False, True, False, False, "Reads redacted audit.jsonl entries"),
    ToolCapability("kali_emergency_stop", 1, False, True, False, False, False, "Always allowed; halts automation and releases keys"),
    ToolCapability("kali_list_directory", 1, False, False, True, False, False, "Lists directory entries inside Kali"),
    ToolCapability("kali_read_file", 1, False, False, True, False, False, "Reads text files inside Kali"),
    ToolCapability("kali_search_files", 1, False, False, True, False, False, "Searches filenames/contents inside Kali"),
    ToolCapability("kali_file_info", 1, False, False, True, False, False, "Reads stat metadata and SHA-256 inside Kali"),
    ToolCapability("kali_get_system_info", 1, False, False, True, False, False, "Reads OS/kernel/CPU/RAM/disk info inside Kali"),
    ToolCapability("kali_list_processes", 1, False, False, True, False, False, "Reads running process list inside Kali"),
    ToolCapability("kali_network_info", 1, False, False, True, False, False, "Reads interfaces/routes/DNS/sockets inside Kali"),
    ToolCapability("kali_service_status", 1, False, False, True, False, False, "Reads systemd service status inside Kali"),
    ToolCapability("kali_wait_for_screen_change", 1, False, True, True, False, False, "Polls screenshots until visual change"),
    ToolCapability("kali_task_create", 1, False, True, False, False, False, "Writes host task JSON under data/tasks/"),
    ToolCapability("kali_task_status", 1, False, False, True, False, False, "Reads host task JSON"),
    ToolCapability("kali_task_update_step", 1, False, True, True, False, False, "Updates host task JSON"),
    ToolCapability("kali_task_resume", 1, False, True, True, False, False, "Inspects visual state and updates task context"),
    ToolCapability("kali_task_list", 1, False, False, True, False, False, "Lists host task JSON files"),
    ToolCapability("kali_visual_inspect", 1, False, True, True, False, False, "Screenshot + window list + dHash; optional evidence"),
    ToolCapability("kali_verify_action", 1, False, True, True, False, False, "Visual diff against baseline; optional evidence"),
    ToolCapability("kali_diagnose_and_recover", 1, True, True, True, False, True, "May reconnect VM or refocus window"),
    ToolCapability("kali_evidence_record", 1, False, True, True, False, False, "Writes immutable SHA-256 artifact under data/evidence/"),
    ToolCapability("kali_evidence_summary", 1, False, True, True, False, False, "Verifies evidence hashes and writes summary.md"),
    ToolCapability("kali_scope_status", 1, False, False, True, False, False, "Reads scope.json status and nftables preview"),
    ToolCapability("kali_finding_list", 1, False, False, True, False, False, "Reads findings from SQLite"),
    ToolCapability("kali_attack_graph", 1, False, False, True, False, False, "Reads attack_edges from SQLite"),
    ToolCapability("kali_export_report", 1, False, True, True, False, False, "Writes report under data/reports/"),
    ToolCapability("kali_tool_catalog", 1, False, False, True, False, False, "Reads catalog and probes installed Kali CLI binaries"),
    ToolCapability("kali_recommend_tools", 1, False, False, True, False, False, "Reads lessons/scope and builds workflow plan"),
    ToolCapability("kali_engineering_brief", 1, False, False, True, False, False, "Reads DB/scope/chain summary"),
    ToolCapability("kali_team_status", 1, False, False, True, False, False, "Reads tool metrics, lessons, and team runs"),
    # Level 2 — Desktop Interaction (GUI input can indirectly launch apps or trigger traffic)
    ToolCapability("kali_mouse_move", 2, False, False, False, False, False, "Moves cursor only; no click/key event"),
    ToolCapability("kali_mouse_click", 2, True, False, False, True, True, "Left-click menus/links; middle/right paste (L4 on terminal/unknown)"),
    ToolCapability("kali_mouse_double_click", 2, True, False, False, True, True, "Can launch desktop icons/files (L4 on terminal/unknown for middle/right)"),
    ToolCapability("kali_mouse_scroll", 2, False, False, False, False, False, "Scrolls wheel only"),
    ToolCapability("kali_mouse_drag", 2, True, False, False, False, True, "Can drag-and-drop or middle-click paste"),
    ToolCapability("kali_type_text", 2, True, True, False, True, True, "Types into focused window; Unicode uses clipboard (L4 on terminal/unknown)"),
    ToolCapability("kali_press_key", 2, True, False, False, True, True, "Sends keys/chords into focused window (L4 on terminal/unknown)"),
    ToolCapability("kali_hotkey", 2, True, False, False, True, True, "Sends shortcuts into focused window (L4 on terminal/unknown)"),
    ToolCapability("kali_open_application", 2, True, False, False, True, True, "Allowlisted GUI apps only with no args/paths; else L4"),
    ToolCapability("kali_focus_window", 2, False, False, True, False, False, "Focuses window via wmctrl/xdotool"),
    ToolCapability("kali_close_window", 2, False, False, True, False, False, "Closes window via wmctrl/xdotool"),
    ToolCapability("kali_session_reconnect", 2, False, True, True, False, False, "Reconnects VirtualBox COM handle"),
    # Level 3 — Command Execution, File Transfer, Scans & Persistent AI Lessons
    ToolCapability("kali_execute_command", 3, True, True, True, True, True, "Read-only allowlist at L3; everything else L4"),
    ToolCapability("kali_write_file", 3, False, True, False, False, False, "Writes text file in Kali; L4 for sensitive system paths"),
    ToolCapability("kali_copy_from", 3, False, True, True, False, False, "Copies guest->host strictly inside data/downloads/"),
    ToolCapability("kali_copy_to", 3, False, True, True, False, False, "Copies host->guest; L4 for sensitive system paths"),
    ToolCapability("kali_record_screen", 3, True, True, True, False, True, "Starts/stops ffmpeg x11grab recording inside Kali"),
    ToolCapability("kali_run_batch", 3, True, True, True, True, True, "Multi-step batch; enforces command/app/input L4 gates"),
    ToolCapability("kali_parsed_scan", 3, True, True, True, True, True, "Runs nmap/curl/robots/whatweb/nikto inside scope"),
    ToolCapability("kali_verify_finding", 3, True, True, True, True, True, "Replays curl/nmap check and writes PoC bundle"),
    ToolCapability("kali_retest_finding", 3, True, True, True, True, True, "Replays check to verify remediation"),
    ToolCapability("kali_learn_feedback", 3, False, True, False, False, False, "Persists lesson in SQLite ai_lessons; full text in approval/audit"),
    ToolCapability("kali_team_run", 3, True, True, True, True, True, "Orchestrates scan + verify + report pipeline"),
    # Level 4 — Disabled / Sensitive
    ToolCapability("kali_scope_apply", 4, False, False, False, False, False, "Disabled: always refuses; root applies nftables outside MCP"),
)

TOOL_CAPABILITY_TABLE: dict[str, ToolCapability] = {c.name: c for c in _CAPABILITIES}

NFTABLES_REQUIRED_TOOLS: frozenset[str] = frozenset(
    c.name for c in _CAPABILITIES if c.requires_nftables
)
