"""Interactive live CMD monitor / CLI for Kali-MCP-Only.

Shows every AI <-> MCP tool call, redacted parameters, responses, errors,
approval tokens, and durations in real time, with single-key interactive controls.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from .audit import AuditLogger
from .config import AppConfig
from .state import ControlStateStore

# ANSI color codes (enabled on Windows via VT100 mode)
RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
CYAN = "\x1b[96m"
MAGENTA = "\x1b[95m"
GREEN = "\x1b[92m"
YELLOW = "\x1b[93m"
RED = "\x1b[91m"
BLUE = "\x1b[94m"
WHITE = "\x1b[97m"


def _enable_windows_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception as exc:
        logging.getLogger(__name__).debug("Failed enabling Windows ANSI mode: %s", exc)


def _fmt_time(iso_ts: str) -> str:
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00")).astimezone()
        return dt.strftime("%H:%M:%S")
    except Exception:
        return iso_ts[11:19] if len(iso_ts) >= 19 else iso_ts


def _truncate(text: str, limit: int = 240) -> str:
    s = text.replace("\r", "").replace("\n", " | ").strip()
    return (s[: limit - 3] + "...") if len(s) > limit else s


def format_event(entry: dict[str, Any], source_label: str = "") -> str:
    ts = _fmt_time(str(entry.get("timestamp", "")))
    tool = str(entry.get("tool_name", "unknown"))
    lvl = entry.get("permission_level", "?")
    approval = str(entry.get("approval_status", ""))
    result = str(entry.get("result", ""))
    dur = float(entry.get("duration_ms", 0.0) or 0.0)
    params = entry.get("parameters") or {}
    resp = entry.get("response_preview")
    err = entry.get("error")

    src_tag = f"{DIM}[{source_label}]{RESET} " if source_label else ""
    lvl_col = RED if lvl == 4 else (YELLOW if lvl == 3 else (BLUE if lvl == 2 else CYAN))

    lines = [
        (
            f"{DIM}[{ts}]{RESET} {src_tag}{MAGENTA}<- AI{RESET} {BOLD}{WHITE}{tool}{RESET} "
            f"{lvl_col}[L{lvl}]{RESET} {DIM}({approval}){RESET}"
        )
    ]

    if params:
        p_str = _truncate(json.dumps(params, ensure_ascii=False, default=str), 280)
        lines.append(f"           {DIM}params :{RESET} {p_str}")

    if result == "ok":
        out = f" {DIM}|{RESET} {_truncate(str(resp), 280)}" if resp else ""
        lines.append(f"           {GREEN}-> OK{RESET} {DIM}({dur:.1f} ms){RESET}{out}")
    elif result == "blocked":
        m = re.search(r"approval_id='([0-9a-zA-Z_-]+)'", str(err or ""))
        hint = f" {YELLOW}[Press A to approve id={m.group(1)}]{RESET}" if m else ""
        lines.append(
            f"           {YELLOW}-> BLOCKED{RESET} {DIM}({dur:.1f} ms){RESET} "
            f"{RED}{_truncate(str(err or ''), 220)}{RESET}{hint}"
        )
    elif result == "emergency_stop_engaged":
        lines.append(f"           {RED}{BOLD}-> EMERGENCY STOP ENGAGED{RESET} {DIM}{_truncate(str(err or params), 200)}{RESET}")
    else:
        lines.append(
            f"           {RED}-> {result.upper()}{RESET} {DIM}({dur:.1f} ms){RESET} "
            f"{RED}{_truncate(str(err or ''), 240)}{RESET}"
        )
    return "\n".join(lines)


def _print_banner(cfg: AppConfig, store: ControlStateStore, watched: list[tuple[str, Path]]) -> None:
    st = store.read()
    estop_str = f"{RED}{BOLD}ACTIVE{RESET}" if st.emergency_stop else f"{GREEN}OFF{RESET}"
    pause_str = f"{YELLOW}PAUSED{RESET}" if st.paused else f"{GREEN}RUNNING{RESET}"
    pending = sum(1 for a in st.pending_approvals.values() if a.status == "pending")
    pend_str = f"{YELLOW}{pending} pending{RESET}" if pending else f"{DIM}0 pending{RESET}"

    print(f"{MAGENTA}{BOLD}{'=' * 78}{RESET}")
    print(f"{MAGENTA}{BOLD}  KALI-MCP-ONLY LIVE MONITOR & CLI  {RESET}{DIM}(v3.0.0 • 58 tools){RESET}")
    print(f"{MAGENTA}{BOLD}{'=' * 78}{RESET}")
    print(
        f"  VM: {CYAN}{cfg.vm_name or cfg.vm_uuid}{RESET}  |  "
        f"Level: {YELLOW}L{st.permission_level}{RESET}  |  "
        f"State: {pause_str}  |  E-Stop: {estop_str}  |  Approvals: {pend_str}"
    )
    print(f"  {DIM}Watching logs:{RESET}")
    for lbl, p in watched:
        exists = f"{GREEN}LIVE{RESET}" if p.is_file() else f"{DIM}waiting...{RESET}"
        print(f"    - [{lbl}] {p} ({exists})")
    print(
        f"  {DIM}Keys:{RESET} {BOLD}[A]{RESET}pprove  {BOLD}[L]{RESET}evel  "
        f"{BOLD}[S]{RESET}tatus  {BOLD}[P]{RESET}ause/Resume  {BOLD}[E]{RESET}-Stop  "
        f"{BOLD}[R]{RESET}eset  {BOLD}[C]{RESET}lear  {BOLD}[H]{RESET}elp  {BOLD}[Q]{RESET}uit"
    )
    print(f"{MAGENTA}{'-' * 78}{RESET}\n")


def _read_tail_lines(path: Path, count: int) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    out: list[dict[str, Any]] = []
    try:
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines()[-count:]:
            if not raw.strip():
                continue
            try:
                out.append(json.loads(raw))
            except json.JSONDecodeError as exc:
                logging.getLogger(__name__).debug("Skipping invalid JSON line in %s: %s", path, exc)
    except OSError as exc:
        logging.getLogger(__name__).debug("Failed reading tail of %s: %s", path, exc)
    return out


def run_monitor(
    cfg: AppConfig,
    store: ControlStateStore,
    audit: AuditLogger,
    *,
    extra_logs: list[Path] | None = None,
    history: int = 8,
    poll_sec: float = 0.25,
) -> int:
    _enable_windows_ansi()
    watched: list[tuple[str, Path]] = [("MCP", Path(cfg.audit_log_file))]
    for idx, p in enumerate(extra_logs or [], start=1):
        rp = Path(p)
        if rp.resolve() != Path(cfg.audit_log_file).resolve():
            label = rp.parent.parent.name if rp.parent.name == "data" else f"EXT{idx}"
            watched.append((label, rp))

    # Print banner + recent history
    os.system("cls" if os.name == "nt" else "clear")
    _print_banner(cfg, store, watched)

    recent: list[tuple[str, str, dict[str, Any]]] = []
    for lbl, p in watched:
        for rec in _read_tail_lines(p, history):
            recent.append((str(rec.get("timestamp", "")), lbl, rec))
    recent.sort(key=lambda x: x[0])
    for _ts, lbl, rec in recent[-history:]:
        print(format_event(rec, source_label=lbl if len(watched) > 1 else ""))
    if recent:
        print(f"{DIM}--- waiting for live AI <-> MCP events ---{RESET}\n", flush=True)
    else:
        print(f"{DIM}No events yet. Any call from Antigravity or an MCP client will appear here live...{RESET}\n", flush=True)

    # Track byte offsets for live tailing
    offsets: dict[Path, int] = {}
    for _lbl, p in watched:
        try:
            offsets[p] = p.stat().st_size if p.is_file() else 0
        except OSError:
            offsets[p] = 0

    use_msvcrt = os.name == "nt"
    if use_msvcrt:
        import msvcrt

    def _handle_key(ch: str) -> bool:
        k = ch.lower()
        if k == "q":
            print(f"\n{DIM}Monitor stopped.{RESET}")
            return False
        if k == "c":
            os.system("cls" if os.name == "nt" else "clear")
            _print_banner(cfg, store, watched)
        elif k == "h":
            print(
                f"\n{CYAN}Commands:{RESET} "
                "[A] list & approve/deny Level 4 requests | [L] set permission level 1-4 | "
                "[S] print status | [P] toggle pause | [E] emergency stop | [R] reset E-Stop | "
                "[C] clear | [Q] quit\n"
            )
        elif k == "s":
            st = store.read()
            print(
                f"\n{CYAN}[STATUS]{RESET} VM={st.vm_state} | Level=L{st.permission_level} | "
                f"Paused={st.paused} | E-Stop={st.emergency_stop} | "
                f"LastTool={st.last_action_tool} | LastErr={st.last_error}\n"
            )
        elif k == "p":
            st = store.read()
            if st.emergency_stop:
                print(f"\n{RED}Cannot resume while E-Stop is active. Press [R] first.{RESET}\n")
            else:
                nst = store.set_paused(not st.paused, reason="Toggled via monitor CLI", changed_by="monitor_cli")
                print(f"\n{YELLOW}[PAUSE]{RESET} paused={nst.paused}\n")
        elif k == "e":
            st = store.trigger_emergency_stop("Emergency stop from monitor CLI", triggered_by="monitor_cli")
            audit.log(
                tool_name="kali_emergency_stop",
                target_vm=cfg.vm_name or cfg.vm_uuid,
                permission_level=1,
                approval_status="auto_approved",
                parameters={"triggered_by": "monitor_cli"},
                result="emergency_stop_engaged",
                event_type="emergency_stop",
            )
            print(f"\n{RED}{BOLD}[E-STOP ENGAGED]{RESET} at {st.emergency_stop_at}\n")
        elif k == "r":
            st = store.reset_emergency_stop(reset_by="monitor_cli")
            print(f"\n{GREEN}[RESET]{RESET} emergency_stop={st.emergency_stop}, paused={st.paused}\n")
        elif k == "l":
            try:
                raw = input(f"\n{YELLOW}Enter new permission level (1-4): {RESET}").strip()
                if raw in ("1", "2", "3", "4"):
                    nst = store.set_permission_level(int(raw), changed_by="monitor_cli")
                    print(f"{GREEN}Permission level set to L{nst.permission_level}{RESET}\n")
                else:
                    print(f"{DIM}Cancelled.{RESET}\n")
            except (EOFError, KeyboardInterrupt):
                print()
        elif k == "a":
            st = store.read()
            pending = [a for a in st.pending_approvals.values() if a.status == "pending"]
            if not pending:
                print(f"\n{DIM}No pending approval requests.{RESET}\n")
            else:
                print(f"\n{YELLOW}Pending approval requests:{RESET}")
                for a in pending:
                    print(f"  - {BOLD}{a.approval_id}{RESET} | L{a.permission_level} | {a.tool_name} | {a.summary}")
                try:
                    aid = input(f"{YELLOW}Approval ID (empty to cancel): {RESET}").strip()
                    if aid:
                        act = input(f"{YELLOW}[A]pprove or [D]eny? {RESET}").strip().lower()
                        if act in ("a", "d"):
                            req = store.decide_approval(aid, approve=(act == "a"), decided_by="monitor_cli")
                            print(f"{GREEN if act == 'a' else RED}Request {aid} -> {req.status}{RESET}\n")
                except Exception as exc:
                    print(f"{RED}Error: {exc}{RESET}\n")
        return True

    try:
        while True:
            # Tail each watched audit.jsonl file
            for lbl, p in watched:
                if not p.is_file():
                    continue
                try:
                    size = p.stat().st_size
                    prev = offsets.get(p, 0)
                    if size < prev:
                        # Log rotated
                        prev = 0
                    if size > prev:
                        with open(p, "r", encoding="utf-8", errors="replace") as fh:
                            fh.seek(prev)
                            chunk = fh.read()
                            offsets[p] = fh.tell()
                        for raw in chunk.splitlines():
                            if not raw.strip():
                                continue
                            try:
                                rec = json.loads(raw)
                            except json.JSONDecodeError:
                                continue
                            print(format_event(rec, source_label=lbl if len(watched) > 1 else ""), flush=True)
                except OSError:
                    continue

            if use_msvcrt and msvcrt.kbhit():
                ch_b = msvcrt.getwch()
                if not _handle_key(ch_b):
                    break

            time.sleep(poll_sec)
    except KeyboardInterrupt:
        print(f"\n{DIM}Monitor stopped.{RESET}")
    return 0
