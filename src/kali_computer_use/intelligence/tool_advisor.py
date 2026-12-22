"""Engineering Tool Advisor: full MCP tool catalog, live Kali CLI discovery, and smart AI guidance.

Provides deterministic, Zero-LLM engineering reasoning (English) so any AI client
connecting to Kali-MCP-Only understands every tool, avoids false positives, respects ScopeGuard,
and follows a disciplined Recon -> Parse -> Verify -> Correlate -> Defend -> Report workflow.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

from ..guest_bridge import GuestBridge
from ..permissions import TOOL_LEVELS
from ..security.scope_guard import ScopeGuard
from ..storage.security_db import SecurityDB

# CLI binaries probed live inside Kali Linux
KALI_CLI_PROBES: dict[str, tuple[str, str]] = {
    "nmap": ("recon", "Port scanning, service/version detection, XML output (-oX -)"),
    "curl": ("http", "HTTP requests, headers, cookies, timing baselines, negative controls"),
    "whatweb": ("fingerprint", "Web technology fingerprinting (--log-json=-)"),
    "nikto": ("web_scan", "Web server misconfiguration & outdated banner scanning"),
    "gobuster": ("enum", "Directory/DNS/vhost brute-force enumeration"),
    "ffuf": ("enum", "Fast web fuzzer for paths/parameters"),
    "nuclei": ("vuln_scan", "Template-based vulnerability verification"),
    "sqlmap": ("web_exploit", "Authorized SQL injection verification"),
    "hydra": ("auth", "Authorized credential strength testing"),
    "openssl": ("tls", "TLS certificate & cipher suite inspection"),
    "dig": ("dns", "DNS record enumeration & resolution checks"),
    "whois": ("osint", "Domain registration metadata"),
    "ss": ("network", "Local listening sockets inspection"),
    "tshark": ("packet", "Packet capture & protocol analysis"),
    "nft": ("defense", "Kernel-level egress firewall enforcement (nftables)"),
    "ffmpeg": ("media", "Live x11grab MP4 desktop recording"),
    "xdotool": ("gui", "X11 window focus, typing & shortcut automation"),
    "wmctrl": ("gui", "X11 window enumeration, maximize & tiling"),
    "xclip": ("gui", "Clipboard injection for Unicode text"),
    "python3": ("runtime", "Scripting, parsing & custom verification harnesses"),
}


@dataclass(frozen=True)
class ToolGuide:
    name: str
    category: str
    level: int
    when_to_use: str
    avoid_when: str
    verify_with: tuple[str, ...] = ()
    next_tools: tuple[str, ...] = ()
    fallback_tools: tuple[str, ...] = ()


# Engineering catalog for ALL 58 MCP tools
_CATALOG: tuple[ToolGuide, ...] = (
    # Visual & Screen
    ToolGuide("kali_screenshot", "visual", 1, "Capture current desktop state before or after GUI actions.", "You only need CLI stdout (prefer kali_execute_command or kali_parsed_scan).", ("kali_visual_inspect",), ("kali_mouse_click", "kali_verify_action"), ("kali_get_screen_info",)),
    ToolGuide("kali_get_screen_info", "visual", 1, "Check resolution and monitor geometry before mouse coordinates.", "Already known in current session.", (), ("kali_screenshot",), ("kali_session_status",)),
    ToolGuide("kali_get_active_window", "visual", 1, "Confirm which window currently owns keyboard focus before typing.", "Running headless shell commands.", (), ("kali_type_text", "kali_press_key"), ("kali_list_windows",)),
    ToolGuide("kali_list_windows", "visual", 1, "Enumerate open X11 windows to obtain exact IDs/titles.", "No GUI interaction is needed.", (), ("kali_focus_window", "kali_close_window"), ("kali_list_processes",)),
    ToolGuide("kali_wait_for_screen_change", "visual", 1, "Wait adaptively for slow GUI transitions or page loads.", "Instant CLI calls.", (), ("kali_verify_action",), ("kali_screenshot",)),
    ToolGuide("kali_visual_inspect", "visual", 1, "Get screenshot + active window + perceptual dHash64 + brightness/contrast in one call.", "Pure text/data queries.", (), ("kali_verify_action",), ("kali_screenshot",)),
    ToolGuide("kali_verify_action", "visual", 1, "Verify a GUI action changed the screen and/or focused expected window.", "Unverified assumptions.", (), ("kali_evidence_record",), ("kali_diagnose_and_recover",)),
    ToolGuide("kali_record_screen", "media", 3, "Record real MP4 x11grab demos or interactive vulnerability PoCs (start/status/stop).", "Static single-frame evidence (use kali_screenshot).", ("kali_file_info",), ("kali_copy_from",), ("kali_screenshot",)),
    # Input
    ToolGuide("kali_mouse_move", "input", 2, "Hover pointer or move cursor inside Kali without stealing Windows focus.", "CLI can accomplish task faster.", ("kali_screenshot",), ("kali_mouse_click",)),
    ToolGuide("kali_mouse_click", "input", 2, "Click verified GUI buttons/coordinates.", "Unchecked coordinates (inspect screen first!).", ("kali_verify_action",), ("kali_type_text",), ("kali_press_key",)),
    ToolGuide("kali_mouse_double_click", "input", 2, "Open desktop icons or select words in GUI.", "Single click suffices.", ("kali_verify_action",), ("kali_list_windows",), ("kali_open_application",)),
    ToolGuide("kali_mouse_scroll", "input", 2, "Scroll long pages or terminal history.", "Prefer reading logs directly with kali_read_file.", ("kali_wait_for_screen_change",), ("kali_screenshot",), ("kali_press_key",)),
    ToolGuide("kali_mouse_drag", "input", 2, "Resize/drag windows or sliders.", "Prefer wmctrl/hotkey tiling when possible.", ("kali_verify_action",), ("kali_screenshot",)),
    ToolGuide("kali_type_text", "input", 2, "Type ASCII or Unicode text into the focused window.", "Window focus is unverified (call kali_focus_window first).", ("kali_verify_action",), ("kali_press_key",), ("kali_execute_command",)),
    ToolGuide("kali_press_key", "input", 2, "Send single keys (enter, esc, tab, etc.).", "Sending full strings (use kali_type_text).", ("kali_verify_action",), ("kali_screenshot",), ("kali_hotkey",)),
    ToolGuide("kali_hotkey", "input", 2, "Execute chords like ctrl+alt+t, ctrl+l, alt+f4.", "Focus is unknown.", ("kali_verify_action",), ("kali_visual_inspect",), ("kali_press_key",)),
    # Window
    ToolGuide("kali_open_application", "window", 2, "Launch GUI apps (qterminal, firefox, burpsuite, etc.).", "Sensitive apps without Level 4 approval.", ("kali_list_windows",), ("kali_focus_window",), ("kali_execute_command",)),
    ToolGuide("kali_focus_window", "window", 2, "Activate window by title/ID before typing or shortcuts.", "Window does not exist yet.", ("kali_get_active_window",), ("kali_type_text",), ("kali_list_windows",)),
    ToolGuide("kali_close_window", "window", 2, "Close unused GUI windows cleanly (force=False first).", "Window may hold unsaved work.", ("kali_list_windows",), (), ("kali_list_processes",)),
    # Session & Safety
    ToolGuide("kali_session_status", "session", 1, "First call of any session: verify VM running, GuestControl ready, permission level & E-Stop.", "Assuming VM is already ready.", (), ("kali_engineering_brief", "kali_scope_status"), ("kali_session_reconnect",)),
    ToolGuide("kali_session_reconnect", "session", 2, "Recover VirtualBox session handle after host sleep or disconnect.", "E-Stop is active.", ("kali_session_status",), ("kali_screenshot",)),
    ToolGuide("kali_get_audit_log", "safety", 1, "Inspect redacted historical calls, errors & approvals.", "Real-time watching (user uses monitor.cmd).", (), ("kali_engineering_brief",)),
    ToolGuide("kali_emergency_stop", "safety", 1, "Immediately halt all automation on unexpected/unsafe behavior.", "Routine pausing (use dashboard/CLI pause).", ("kali_session_status",)),
    # Files & Transfer
    ToolGuide("kali_list_directory", "filesystem", 1, "Inspect directory entries cleanly as JSON.", "Need file content (use kali_read_file).", (), ("kali_file_info", "kali_read_file"), ("kali_execute_command",)),
    ToolGuide("kali_read_file", "filesystem", 1, "Read bounded text files with line slicing.", "Binary files like .mp4/.png (use kali_copy_from!).", (), ("kali_file_info",), ("kali_copy_from",)),
    ToolGuide("kali_write_file", "filesystem", 3, "Write text/scripts via safe base64 transport.", "Binary payloads (use kali_copy_to) or /etc without L4 approval.", ("kali_file_info", "kali_read_file"), ("kali_execute_command",), ("kali_copy_to",)),
    ToolGuide("kali_search_files", "filesystem", 1, "Search filenames or text contents under a directory.", "Reading one known file.", (), ("kali_read_file",), ("kali_list_directory",)),
    ToolGuide("kali_file_info", "filesystem", 1, "Check stat metadata & SHA-256 checksum before/after transfers.", "Listing whole directory.", (), ("kali_copy_from",), ("kali_list_directory",)),
    ToolGuide("kali_copy_from", "filesystem", 3, "Transfer binary/large files (.mp4, .png, .zip, logs) from Kali to Windows with SHA-256.", "Small text snippets (kali_read_file is faster).", ("kali_file_info",), (), ()),
    ToolGuide("kali_copy_to", "filesystem", 3, "Transfer binary/large files from Windows to Kali with SHA-256 (L4 for system paths).", "Small scripts (kali_write_file is simpler).", ("kali_file_info",), ("kali_execute_command",), ("kali_write_file",)),
    # System / Network / Commands
    ToolGuide("kali_get_system_info", "system", 1, "Gather OS, kernel, CPU, RAM, disk & display snapshot.", "Checking single process.", (), ("kali_network_info", "kali_tool_catalog"), ("kali_execute_command",)),
    ToolGuide("kali_list_processes", "system", 1, "Inspect running processes sorted by memory with optional filter.", "Checking systemd status (use kali_service_status).", (), ("kali_service_status",), ("kali_execute_command",)),
    ToolGuide("kali_network_info", "network", 1, "Inspect IP addresses, routes, DNS & listening sockets.", "Scanning remote targets (use kali_parsed_scan).", (), ("kali_scope_status",), ("kali_execute_command",)),
    ToolGuide("kali_service_status", "service", 1, "Check systemd service state accurately (exact exit codes).", "Non-systemd background processes (use kali_list_processes).", (), ("kali_list_processes",), ("kali_execute_command",)),
    ToolGuide("kali_execute_command", "command", 3, "Run scoped shell commands with true guest exit code recovery.", "Standard web scans (prefer kali_parsed_scan for clean JSON + DB correlation!).", ("kali_verify_action", "kali_file_info"), ("kali_evidence_record",), ("kali_run_batch",)),
    ToolGuide("kali_run_batch", "command", 3, "Execute up to 50 ordered steps (commands/input/sleep/windows) in ONE fast round-trip.", "Need intermediate AI reasoning between every step.", ("kali_visual_inspect",), ("kali_evidence_record",), ("kali_execute_command",)),
    # Tasks, Recovery & Legacy Evidence
    ToolGuide("kali_task_create", "task", 1, "Start a persistent multi-step plan with isolated SHA-256 evidence dir.", "Trivial one-shot read query.", ("kali_task_status",), ("kali_task_update_step",)),
    ToolGuide("kali_task_status", "task", 1, "Inspect persistent task progress and step results.", "No active task.", (), ("kali_task_resume",), ("kali_task_list",)),
    ToolGuide("kali_task_update_step", "task", 1, "Log actual results, observations & evidence refs after each step.", "Before executing the step.", ("kali_task_status",), ("kali_evidence_record",)),
    ToolGuide("kali_task_resume", "task", 1, "Resume an interrupted task from its exact next pending step.", "Starting a brand-new task.", ("kali_task_status",), ("kali_task_update_step",)),
    ToolGuide("kali_task_list", "task", 1, "List recent persistent tasks.", "Already know exact task_id.", (), ("kali_task_status",)),
    ToolGuide("kali_diagnose_and_recover", "recovery", 1, "Classify runtime failures and apply safe idempotent recovery.", "Intentional policy blocks (L4/ScopeGuard).", ("kali_session_status",), ("kali_task_update_step",)),
    ToolGuide("kali_evidence_record", "evidence", 1, "Write an immutable SHA-256 artifact inside a task folder.", "Structured finding verification (use kali_verify_finding!).", ("kali_evidence_summary",), ("kali_evidence_summary",)),
    ToolGuide("kali_evidence_summary", "evidence", 1, "Verify SHA-256 integrity of every task artifact and emit summary.md.", "Before recording artifacts.", (), ("kali_export_report",)),
    # v2.0 Proof-Driven Security Engine
    ToolGuide("kali_scope_status", "security", 1, "Always check before any scan: verify allowed CIDRs, domains, ports, window & HMAC.", "Skipping scope checks!", (), ("kali_parsed_scan",), ()),
    ToolGuide("kali_scope_apply", "security", 4, "Enforce nftables egress firewall inside Kali kernel from scope.json (L4 approval).", "scope.json is unverified or disabled.", ("kali_scope_status",), ("kali_parsed_scan",)),
    ToolGuide("kali_parsed_scan", "scanner", 3, "Preferred way to scan authorized web targets: outputs clean JSON, SQLite dedup, confidence & attack graph.", "Target not yet verified in scope.json.", ("kali_finding_list",), ("kali_verify_finding", "kali_attack_graph"), ("kali_execute_command",)),
    ToolGuide("kali_verify_finding", "verification", 3, "MANDATORY before reporting any finding: fresh replay + negative control + SHA-256 PoC bundle + Sigma/Suricata.", "Reporting raw unverified scanner lines.", ("kali_export_report",), ("kali_attack_graph", "kali_retest_finding", "kali_export_report")),
    ToolGuide("kali_finding_list", "verification", 1, "Read deduplicated SQLite findings ranked by composite Risk Score.", "No scans have been run yet.", (), ("kali_verify_finding", "kali_attack_graph")),
    ToolGuide("kali_attack_graph", "intelligence", 1, "Retrieve Zero-LLM attack chains (e.g. missing CSP + insecure cookie => session hijack).", "Single isolated observation.", (), ("kali_verify_finding", "kali_export_report")),
    ToolGuide("kali_retest_finding", "verification", 3, "Closed-loop fix check: re-run PoC after patch and transition finding to REMEDIATED.", "Finding was never verified first.", ("kali_finding_list",), ("kali_export_report",)),
    ToolGuide("kali_export_report", "reporting", 1, "Generate offline MD/HTML/JSON report with stats & hash-chain verification.", "Before verifying key findings with kali_verify_finding.", (), ("kali_copy_from",)),
    # v2.1 Tool Intelligence & Engineering Guidance
    ToolGuide("kali_tool_catalog", "intelligence", 1, "Discover all 58 MCP tools (when to use, verify, fallback) + live installed Kali CLI tools & versions.", "Repeated identical call in same turn.", (), ("kali_recommend_tools",)),
    ToolGuide("kali_recommend_tools", "intelligence", 1, "Get a step-by-step engineering workflow, prior learned lessons & guardrails for any goal.", "No goal provided.", (), ("kali_team_run", "kali_parsed_scan", "kali_verify_finding")),
    ToolGuide("kali_engineering_brief", "intelligence", 1, "Get a compact situational engineering brief: VM + scope + unverified high-risk findings + next 3 actions.", "Pure file-read tasks.", (), ("kali_team_run", "kali_verify_finding", "kali_export_report")),
    # v2.2 AI-Learning Engineering Team Orchestration
    ToolGuide("kali_learn_feedback", "learning", 1, "Persist AI corrections, verified patterns, or false-positive lessons in SQLite to improve future plans.", "Unverified speculation without evidence.", ("kali_team_status",), ("kali_recommend_tools", "kali_team_run")),
    ToolGuide("kali_team_status", "learning", 1, "Inspect live tool reliability telemetry, stored AI lessons & recent multi-role team runs.", "Already inspected in current turn.", (), ("kali_team_run",)),
    ToolGuide("kali_team_run", "team", 3, "Execute the full 5-role Engineering Team pipeline (Preflight -> Recon -> Verify -> Defend/Learn -> Report).", "Target is out of scope.", ("kali_team_status", "kali_export_report"), ("kali_retest_finding", "kali_export_report"), ("kali_parsed_scan",)),
)

TOOL_GUIDE_MAP: dict[str, ToolGuide] = {g.name: g for g in _CATALOG}


class ToolAdvisor:
    """Understands all MCP tools + live Kali binaries and produces disciplined engineering guidance."""

    def __init__(self, guest: GuestBridge, db: SecurityDB, scope: ScopeGuard) -> None:
        self.guest = guest
        self.db = db
        self.scope = scope
        self._cli_cache: dict[str, dict[str, Any]] | None = None

    def discover_kali_cli_tools(self, *, refresh: bool = False) -> dict[str, dict[str, Any]]:
        """Probe which security/GUI binaries are actually installed inside Kali + versions."""
        if self._cli_cache is not None and not refresh:
            return self._cli_cache
        names = " ".join(KALI_CLI_PROBES.keys())
        script = (
            f"for t in {names}; do "
            "  p=$(command -v \"$t\" 2>/dev/null || true); "
            "  if [ -n \"$p\" ]; then echo \"OK|$t|$p\"; else echo \"NO|$t|\"; fi; "
            "done"
        )
        found: dict[str, dict[str, Any]] = {}
        try:
            res = self.guest.run_shell(script, timeout_sec=12.0)
            for ln in res.stdout.splitlines():
                parts = ln.strip().split("|", 2)
                if len(parts) != 3:
                    continue
                status, name, path = parts
                cat, role = KALI_CLI_PROBES.get(name, ("other", ""))
                found[name] = {"installed": status == "OK", "path": path, "category": cat, "role": role}
        except Exception as exc:
            for name, (cat, role) in KALI_CLI_PROBES.items():
                found[name] = {"installed": None, "path": "", "category": cat, "role": role, "probe_error": str(exc)}
        self._cli_cache = found
        return found

    def get_catalog(self, category: str | None = None, include_vm_tools: bool = True, refresh_vm_tools: bool = False) -> dict[str, Any]:
        guides = [asdict(g) for g in _CATALOG if (not category or g.category == category.lower())]
        out: dict[str, Any] = {
            "total_mcp_tools": len(TOOL_LEVELS),
            "cataloged_tools": len(_CATALOG),
            "coverage_complete": set(TOOL_GUIDE_MAP.keys()) == set(TOOL_LEVELS.keys()),
            "filtered_count": len(guides),
            "categories": sorted({g.category for g in _CATALOG}),
            "mcp_tools": guides,
        }
        if include_vm_tools:
            cli = self.discover_kali_cli_tools(refresh=refresh_vm_tools)
            out["kali_cli_installed"] = sum(1 for v in cli.values() if v.get("installed") is True)
            out["kali_cli_tools"] = cli
        return out

    def recommend_workflow(self, goal: str, target_url: str | None = None) -> dict[str, Any]:
        """Deterministic English goal analyzer returning an engineering execution playbook with learned lessons."""
        g = goal.strip().lower()
        t = (target_url or "").strip() or "http://127.0.0.1:8080"

        def _has(*words: str) -> bool:
            return any(w in g for w in words)

        steps: list[dict[str, Any]] = []
        guardrails: list[str] = [
            "Check scope FIRST (kali_scope_status) before touching any network target.",
            "Never report a raw scanner line as a confirmed vulnerability — require kali_verify_finding (VERIFIED + SHA-256).",
            "Prefer structured tools (kali_parsed_scan / kali_team_run) over raw shell text dumps to preserve accuracy.",
        ]
        workflow_type = "general_engineering"

        if _has("record", "video", "screen", "demo", "capture"):
            workflow_type = "live_video_demo"
            steps = [
                {"phase": "1_preflight", "tool": "kali_session_status", "args": {}, "why": "Confirm VM running and GUI bridge ready."},
                {"phase": "2_record_start", "tool": "kali_record_screen", "args": {"action": "start", "framerate": 25}, "why": "Begin live x11grab MP4 capture."},
                {"phase": "3_execute_batch", "tool": "kali_run_batch", "args": {"steps": [{"type": "open_app", "application": "qterminal"}]}, "why": "Execute smooth choreographed GUI/terminal actions in one round-trip."},
                {"phase": "4_record_stop", "tool": "kali_record_screen", "args": {"action": "stop"}, "why": "Send SIGINT cleanly to finalize MP4 moov header."},
                {"phase": "5_transfer", "tool": "kali_copy_from", "args": {"guest_path": "<mp4_path>", "host_path": "<windows_mp4>"}, "why": "Copy binary MP4 with SHA-256 verification."},
            ]
        elif _has("patch", "retest", "fix", "remediat", "close"):
            workflow_type = "closed_loop_remediation"
            steps = [
                {"phase": "1_list", "tool": "kali_finding_list", "args": {"status": "VERIFIED"}, "why": "Select verified findings needing closure."},
                {"phase": "2_retest", "tool": "kali_retest_finding", "args": {"finding_id": "<finding_id>"}, "why": "Re-run PoC independently; transitions to REMEDIATED only when condition disappears."},
                {"phase": "3_learn", "tool": "kali_learn_feedback", "args": {"topic": "remediation", "lesson": "<outcome>"}, "why": "Store remediation insight for future runs."},
                {"phase": "4_report", "tool": "kali_export_report", "args": {"format": "html"}, "why": "Export updated report with remediation proof & hash chain."},
            ]
        elif _has("scan", "pentest", "web", "nmap", "nikto", "whatweb", "header", "cookie", "recon", "vuln", "audit", "assess"):
            workflow_type = "authorized_web_assessment"
            scope_chk = self.scope.check_target(t)
            if not scope_chk.allowed:
                guardrails.insert(0, f"SCOPE BLOCKED for '{t}': {scope_chk.reason}. Do NOT scan until authorized in config/scope.json.")
            steps = [
                {"phase": "1_scope", "tool": "kali_scope_status", "args": {}, "why": "Confirm target, ports, time window & HMAC signature before any network packet."},
                {"phase": "2_team_or_scan", "tool": "kali_team_run", "args": {"goal": goal, "target_url": t, "verify_top_n": 3}, "why": "Run full 5-role Engineering Team pipeline (Recon -> Verify -> Correlate -> Learn -> Report)."},
                {"phase": "3_correlate", "tool": "kali_attack_graph", "args": {}, "why": "Detect chained attack paths (e.g. missing CSP + weak cookie)."},
                {"phase": "4_learn", "tool": "kali_learn_feedback", "args": {"topic": "web_scan", "lesson": "<ai_insight>"}, "why": "Record AI insight so future assessments improve automatically."},
            ]
        elif _has("verify", "proof", "poc", "false positive", "confirm"):
            workflow_type = "proof_verification"
            steps = [
                {"phase": "1_list", "tool": "kali_finding_list", "args": {}, "why": "Identify highest-risk unverified findings first."},
                {"phase": "2_verify", "tool": "kali_verify_finding", "args": {"finding_id": "<finding_id>", "capture_screenshot": True}, "why": "Runs fresh replay + negative control + evidence gate + Sigma/Suricata + SHA-256 PoC bundle."},
                {"phase": "3_graph", "tool": "kali_attack_graph", "args": {}, "why": "Inspect correlated compound risks."},
                {"phase": "4_report", "tool": "kali_export_report", "args": {"format": "md"}, "why": "Publish tamper-evident report."},
            ]
        elif _has("copy", "transfer", "upload", "download", "mp4", "binary"):
            workflow_type = "binary_file_transfer"
            steps = [
                {"phase": "1_stat", "tool": "kali_file_info", "args": {"path": "<guest_path>"}, "why": "Verify source exists, check size & SHA-256."},
                {"phase": "2_copy", "tool": "kali_copy_from", "args": {"guest_path": "<guest_path>", "host_path": "<host_path>"}, "why": "Use binary-safe GuestControl copy (never kali_read_file for binaries!)."},
            ]
            guardrails.append("Use kali_copy_to for Windows -> Kali; writing to /etc or /usr automatically requires Level 4 approval.")
        elif _has("report", "summary", "chain", "evidence", "integrity"):
            workflow_type = "reporting_and_integrity"
            steps = [
                {"phase": "1_brief", "tool": "kali_engineering_brief", "args": {}, "why": "Check chain integrity, stats & unverified gaps."},
                {"phase": "2_export", "tool": "kali_export_report", "args": {"format": "md"}, "why": "Export Markdown report (or html/json)."},
            ]
        elif _has("team", "learn", "telemetry", "feedback"):
            workflow_type = "team_learning"
            steps = [
                {"phase": "1_team_status", "tool": "kali_team_status", "args": {}, "why": "Inspect tool reliability scores, learned lessons & recent team runs."},
                {"phase": "2_team_run", "tool": "kali_team_run", "args": {"goal": goal, "target_url": target_url}, "why": "Execute full coordinated 5-role pipeline."},
            ]
        else:
            steps = [
                {"phase": "1_status", "tool": "kali_session_status", "args": {}, "why": "Verify VM & bridge health."},
                {"phase": "2_brief", "tool": "kali_engineering_brief", "args": {}, "why": "Assess active state, scope & priorities."},
                {"phase": "3_catalog", "tool": "kali_tool_catalog", "args": {}, "why": "Pick the exact best-fit tool before executing."},
            ]

        lessons = self.db.list_lessons(workflow_type=workflow_type, limit=5)
        return {
            "goal": goal,
            "workflow_type": workflow_type,
            "target_url": t if target_url else None,
            "engineering_principles": [
                "Observe -> Hypothesize -> Verify (Negative Control + Replay) -> Correlate -> Defend -> Learn -> Report",
                "Fail-closed on ScopeGuard and Level 4 sensitive operations",
                "Prefer minimal-impact deterministic proof over aggressive exploits",
            ],
            "learned_lessons": [{"lesson_id": l["lesson_id"], "topic": l["topic"], "lesson": l["lesson_text"]} for l in lessons],
            "guardrails": guardrails,
            "recommended_steps": steps,
        }

    def engineering_brief(self) -> dict[str, Any]:
        """Synthesize current VM scope, DB stats, risks & top 3 concrete next engineering actions."""
        stats = self.db.summary_stats()
        scope_st = self.scope.status()
        findings = self.db.list_findings()
        edges = self.db.list_attack_edges()
        unverified = [f for f in findings if f["status"] in ("HYPOTHESIS", "OBSERVED", "REPRODUCED")]
        verified = [f for f in findings if f["status"] == "VERIFIED"]
        chain_ok = stats["evidence_chain"]["integrity_ok"]

        next_actions: list[dict[str, Any]] = []
        if not scope_st["enabled"] or not scope_st["signature_ok"] or not scope_st["window_ok"]:
            next_actions.append({"priority": 1, "tool": "kali_scope_status", "reason": "Verify ScopeGuard window/signature before scanning."})
        if not chain_ok:
            next_actions.append({"priority": 1, "tool": "kali_get_audit_log", "reason": "ALERT: Evidence SHA-256 hash chain integrity check failed!"})
        if unverified:
            top = unverified[0]
            next_actions.append({
                "priority": 1,
                "tool": "kali_verify_finding",
                "args": {"finding_id": top["finding_id"], "capture_screenshot": True},
                "reason": f"{len(unverified)} finding(s) remain unverified. Highest risk: '{top['title']}' (risk={top['risk_score']}, severity={top['severity']}).",
            })
        elif not findings:
            next_actions.append({
                "priority": 2,
                "tool": "kali_parsed_scan",
                "reason": "No findings recorded yet. Run an authorized structured scan against an in-scope target.",
            })
        if verified:
            next_actions.append({
                "priority": 2,
                "tool": "kali_export_report",
                "args": {"format": "html"},
                "reason": f"{len(verified)} verified finding(s) ready for tamper-evident reporting.",
            })
        if edges:
            next_actions.append({
                "priority": 3,
                "tool": "kali_attack_graph",
                "reason": f"{len(edges)} correlated attack-graph edge(s) detected — review compound risk chains.",
            })

        return {
            "scope": {
                "enabled": scope_st["enabled"],
                "engagement_id": scope_st["engagement_id"],
                "allowed_cidrs": scope_st["allowed_cidrs"],
                "window_ok": scope_st["window_ok"],
                "signature_ok": scope_st["signature_ok"],
            },
            "db_summary": stats,
            "unverified_count": len(unverified),
            "verified_count": len(verified),
            "attack_edges_count": len(edges),
            "top_findings": [
                {
                    "finding_id": f["finding_id"],
                    "severity": f["severity"],
                    "status": f["status"],
                    "risk_score": f["risk_score"],
                    "confidence": f["confidence_score"],
                    "title": f["title"],
                }
                for f in findings[:5]
            ],
            "recommended_next_actions": next_actions[:4],
        }
