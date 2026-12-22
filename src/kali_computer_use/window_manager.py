"""Window management and application launcher via GuestControl (wmctrl / xdotool)."""

from __future__ import annotations

import json
import shlex
from typing import Any

from .guest_bridge import GuestBridge


class WindowManager:
    """Inspects, focuses, closes, and launches X11 desktop windows inside Kali."""

    def __init__(self, guest: GuestBridge) -> None:
        self.guest = guest

    def _require_ready(self) -> None:
        if not self.guest.is_configured():
            raise RuntimeError(
                "Window management requires GuestControl credentials configured locally on Windows "
                "(see docs/INSTALL_GUIDE_AR.md or config/config.example.json)."
            )

    def get_active_window(self) -> dict[str, Any]:
        self._require_ready()
        script = (
            "if ! command -v xdotool >/dev/null 2>&1; then "
            "  echo '{\"error\":\"xdotool not installed in Kali\"}'; exit 0; "
            "fi; "
            "WIN=$(xdotool getactivewindow 2>/dev/null || true); "
            "if [ -z \"$WIN\" ]; then echo '{\"window_id\":null,\"title\":null}'; exit 0; fi; "
            "TITLE=$(xdotool getwindowname \"$WIN\" 2>/dev/null || true); "
            "WPID=$(xdotool getwindowpid \"$WIN\" 2>/dev/null || true); "
            "PROC=''; if [ -n \"$WPID\" ]; then PROC=$(ps -p \"$WPID\" -o comm= 2>/dev/null || true); fi; "
            "python3 -c 'import json,sys; print(json.dumps({\"window_id\":sys.argv[1],\"title\":sys.argv[2],\"pid\":(int(sys.argv[3]) if sys.argv[3].isdigit() else None),\"process\":sys.argv[4] or None}))' "
            "\"$WIN\" \"$TITLE\" \"$WPID\" \"$PROC\""
        )
        res = self.guest.run_shell(script, timeout_sec=10.0, with_gui_env=True)
        if res.returncode != 0:
            raise RuntimeError(f"get_active_window failed: {res.stderr.strip() or res.stdout.strip()}")
        text = res.stdout.strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"raw": text}

    def list_windows(self, include_untitled: bool = False) -> list[dict[str, Any]]:
        self._require_ready()
        script = (
            "if command -v wmctrl >/dev/null 2>&1; then "
            "  wmctrl -lp; "
            "elif command -v xdotool >/dev/null 2>&1; then "
            "  xdotool search --onlyvisible --name '' 2>/dev/null | while read -r id; do "
            "    name=$(xdotool getwindowname \"$id\" 2>/dev/null || true); "
            "    pid=$(xdotool getwindowpid \"$id\" 2>/dev/null || echo 0); "
            "    printf '%s 0 %s kali %s\\n' \"$id\" \"$pid\" \"$name\"; "
            "  done; "
            "else "
            "  echo 'MISSING_WINDOW_TOOLS' >&2; exit 127; "
            "fi"
        )
        res = self.guest.run_shell(script, timeout_sec=10.0, with_gui_env=True)
        if res.returncode != 0:
            raise RuntimeError(f"list_windows failed: {res.stderr.strip() or res.stdout.strip()}")
        windows: list[dict[str, Any]] = []
        for line in res.stdout.splitlines():
            parts = line.split(None, 4)
            if len(parts) < 4:
                continue
            win_id, desktop, pid_str, host = parts[0], parts[1], parts[2], parts[3]
            title = parts[4].strip() if len(parts) == 5 else ""
            pid = int(pid_str) if pid_str.isdigit() else None
            if not include_untitled and not title and (pid is None or pid == 0):
                continue
            windows.append(
                {
                    "window_id": win_id,
                    "desktop": desktop,
                    "pid": pid,
                    "host": host,
                    "title": title,
                }
            )
        return windows

    def focus_window(self, window_identifier: str) -> dict[str, Any]:
        self._require_ready()
        ident = window_identifier.strip()
        if not ident:
            raise ValueError("window_identifier cannot be empty")
        q_ident = shlex.quote(ident)
        if ident.startswith("0x") or ident.isdigit():
            script = (
                f"if command -v wmctrl >/dev/null 2>&1 && [[ {q_ident} == 0x* ]]; then "
                f"  wmctrl -ia {q_ident}; "
                f"else xdotool windowactivate --sync {q_ident}; fi"
            )
        else:
            script = (
                f"if command -v wmctrl >/dev/null 2>&1; then "
                f"  wmctrl -a {q_ident}; "
                f"else xdotool search --onlyvisible --name {q_ident} | head -n1 | xargs -r xdotool windowactivate --sync; fi"
            )
        res = self.guest.run_shell(script, timeout_sec=10.0, with_gui_env=True)
        if res.returncode != 0:
            raise RuntimeError(f"focus_window failed: {res.stderr.strip() or res.stdout.strip()}")
        return {"focused": ident, "status": "ok"}

    def close_window(self, window_identifier: str, force: bool = False) -> dict[str, Any]:
        self._require_ready()
        ident = window_identifier.strip()
        if not ident:
            raise ValueError("window_identifier cannot be empty")
        q_ident = shlex.quote(ident)
        if force:
            script = f"xdotool windowkill {q_ident}"
        elif ident.startswith("0x"):
            script = f"wmctrl -ic {q_ident}"
        elif ident.isdigit():
            script = f"xdotool windowclose {q_ident}"
        else:
            script = (
                f"if command -v wmctrl >/dev/null 2>&1; then wmctrl -c {q_ident}; "
                f"else xdotool search --onlyvisible --name {q_ident} | head -n1 | xargs -r xdotool windowclose; fi"
            )
        res = self.guest.run_shell(script, timeout_sec=10.0, with_gui_env=True)
        if res.returncode != 0:
            raise RuntimeError(f"close_window failed: {res.stderr.strip() or res.stdout.strip()}")
        return {"closed": ident, "force": force, "status": "ok"}

    def open_application(self, application: str, args: list[str] | None = None) -> dict[str, Any]:
        self._require_ready()
        app = application.strip()
        if not app:
            raise ValueError("application cannot be empty")
        arg_str = " ".join(shlex.quote(a) for a in (args or []))
        cmd = f"nohup {shlex.quote(app)} {arg_str} >/dev/null 2>&1 & echo $!"
        res = self.guest.run_shell(cmd, timeout_sec=10.0, with_gui_env=True)
        if res.returncode != 0:
            raise RuntimeError(f"open_application failed: {res.stderr.strip() or res.stdout.strip()}")
        pid_text = res.stdout.strip().splitlines()[-1] if res.stdout.strip() else ""
        return {
            "application": app,
            "args": args or [],
            "pid": int(pid_text) if pid_text.isdigit() else None,
            "status": "launched",
        }
