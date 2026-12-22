"""Guest communication bridge via VirtualBox GuestControl (zero VM network changes).

Used for window management (wmctrl/xdotool), application launching, Unicode/Arabic text
injection (xclip/xdotool), and authorized command execution (Levels 3-4).

Credentials are read strictly from local host env/file and NEVER passed to MCP or logs.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import re
import secrets
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import AppConfig, load_config


@dataclass(frozen=True)
class GuestExecResult:
    returncode: int
    stdout: str
    stderr: str
    truncated: bool = False
    timed_out: bool = False
    guest_pid: int | None = None


class GuestBridgeError(RuntimeError):
    """Raised when GuestControl is unavailable, unauthenticated, or fails."""


@contextmanager
def _temp_password_file(password: str) -> Iterator[str]:
    """Write password to a short-lived temp file so it never appears in process argv."""
    fd, path = tempfile.mkstemp(prefix="kcu_")
    try:
        try:
            os.chmod(path, 0o600)
        except OSError as exc:
            logging.getLogger(__name__).debug("chmod 0o600 skipped on temp password file: %s", exc)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(password)
        yield path
    finally:
        try:
            os.remove(path)
        except OSError as exc:
            logging.getLogger(__name__).debug("Failed removing temp password file %s: %s", path, exc)


class GuestBridge:
    """Executes bounded commands inside Kali via VBoxManage guestcontrol."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self._last_cfg_mtime: float = self._get_cfg_mtime()

    def _get_cfg_mtime(self) -> float:
        if not self.config.config_path:
            return 0.0
        p = Path(self.config.config_path)
        try:
            return p.stat().st_mtime if p.is_file() else 0.0
        except OSError:
            return 0.0

    def _maybe_reload_config(self) -> None:
        """Hot-reload config.json if modified on disk (no Antigravity restart needed)."""
        if not self.config.config_path:
            return
        cur = self._get_cfg_mtime()
        if cur > 0.0 and cur != self._last_cfg_mtime:
            try:
                fresh = load_config(self.config.config_path)
                self.config.guest_channel = fresh.guest_channel
                self.config.guest_username = fresh.guest_username
                self.config.guest_password_env = fresh.guest_password_env
                self.config.guest_password_file = fresh.guest_password_file
                self.config.guest_display = fresh.guest_display
                self.config.guest_xauthority = fresh.guest_xauthority
                self.config.command_timeout_sec = fresh.command_timeout_sec
                self.config.command_max_output_bytes = fresh.command_max_output_bytes
                self._last_cfg_mtime = cur
            except Exception as exc:
                logging.getLogger(__name__).debug("GuestBridge config reload skipped: %s", exc)

    def is_configured(self) -> bool:
        self._maybe_reload_config()
        if self.config.guest_channel != "guestcontrol":
            return False
        if not self.config.guest_username:
            return False
        if self.config.guest_password_file and Path(self.config.guest_password_file).is_file():
            return True
        return bool(self.config.resolve_guest_password())

    def status_summary(self) -> dict[str, Any]:
        self._maybe_reload_config()
        return {
            "channel": self.config.guest_channel,
            "username_configured": bool(self.config.guest_username),
            "password_configured": bool(
                (self.config.guest_password_file and Path(self.config.guest_password_file).is_file())
                or self.config.resolve_guest_password()
            ),
            "password_file_configured": bool(self.config.guest_password_file),
            "display": self.config.guest_display,
            "ready": self.is_configured(),
        }

    @contextmanager
    def _auth_args_ctx(self) -> Iterator[tuple[str, list[str]]]:
        """Validate GuestControl auth config and yield (vm_target, auth_cli_args) using --passwordfile only."""
        if self.config.guest_channel != "guestcontrol":
            raise GuestBridgeError("GuestControl channel is disabled in config.")
        username = self.config.guest_username
        password = self.config.resolve_guest_password()
        if not username or (not password and not self.config.guest_password_file):
            raise GuestBridgeError(
                "GuestControl credentials are not configured locally. "
                f"Set environment variable '{self.config.guest_password_env}' or configure "
                "'guest_password_file' in config/config.json. Never share passwords in chat."
            )
        target = self.config.vm_uuid or self.config.vm_name
        if self.config.guest_password_file:
            yield target, ["--username", username, "--passwordfile", self.config.guest_password_file]
        else:
            with _temp_password_file(str(password)) as pw_path:
                yield target, ["--username", username, "--passwordfile", pw_path]

    def run_executable(
        self,
        exe: str,
        args: list[str],
        *,
        timeout_sec: float | None = None,
        extra_env: dict[str, str] | None = None,
        max_output_bytes: int | None = None,
    ) -> GuestExecResult:
        timeout = float(timeout_sec or self.config.command_timeout_sec)
        max_bytes = int(max_output_bytes or self.config.command_max_output_bytes)

        with self._auth_args_ctx() as (target, auth):
            cmd = [
                self.config.vboxmanage_path,
                "guestcontrol",
                target,
                "run",
                "--exe",
                exe,
                "--arg0",
                exe,
                *auth,
                "--timeout",
                str(int(timeout * 1000)),
                "--wait-stdout",
                "--wait-stderr",
            ]

            env_vars = dict(extra_env or {})
            for k, v in env_vars.items():
                cmd.extend(["--putenv", f"{k}={v}"])

            if args:
                cmd.append("--")
                cmd.extend(args)

            try:
                proc = subprocess.run(
                    cmd,
                    check=False,
                    capture_output=True,
                    timeout=timeout + 5.0,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except subprocess.TimeoutExpired:
                return GuestExecResult(
                    returncode=-1,
                    stdout="",
                    stderr=f"Command timed out after {timeout:.1f}s",
                    timed_out=True,
                )

        stdout_bytes = proc.stdout or b""
        stderr_bytes = proc.stderr or b""
        truncated = False
        if len(stdout_bytes) > max_bytes:
            stdout_bytes = stdout_bytes[:max_bytes]
            truncated = True
        if len(stderr_bytes) > max_bytes:
            stderr_bytes = stderr_bytes[:max_bytes]
            truncated = True

        return GuestExecResult(
            returncode=proc.returncode,
            stdout=stdout_bytes.decode("utf-8", errors="replace"),
            stderr=stderr_bytes.decode("utf-8", errors="replace"),
            truncated=truncated,
        )

    def run_shell(
        self,
        command: str,
        *,
        timeout_sec: float | None = None,
        with_gui_env: bool = False,
        max_output_bytes: int | None = None,
    ) -> GuestExecResult:
        env: dict[str, str] = {}
        if with_gui_env:
            env["DISPLAY"] = self.config.guest_display or ":0"
            if self.config.guest_xauthority:
                env["XAUTHORITY"] = self.config.guest_xauthority
            else:
                env["XAUTHORITY"] = f"/home/{self.config.guest_username}/.Xauthority"
        nonce = secrets.token_hex(4)
        marker_prefix = f"__KCU_PID_{nonce}:"
        rc_marker_prefix = f"__KCU_RC_{nonce}:"
        wrapped = (
            f"printf '{marker_prefix}%s__\\n' \"$$\" >&2; "
            f"(\n{command}\n); "
            f"__kcu_rc=$?; "
            f"printf '{rc_marker_prefix}%s__\\n' \"$__kcu_rc\" >&2; "
            f"exit $__kcu_rc"
        )
        raw_res = self.run_executable(
            "/bin/bash",
            ["-lc", wrapped],
            timeout_sec=timeout_sec,
            extra_env=env,
            max_output_bytes=max_output_bytes,
        )
        guest_pid: int | None = None
        true_rc = raw_res.returncode
        cleaned_stderr = raw_res.stderr
        m = re.search(rf"(?m)^{re.escape(marker_prefix)}(\d+)__\r?\n?", cleaned_stderr)
        if m:
            try:
                guest_pid = int(m.group(1))
            except ValueError:
                guest_pid = None
            cleaned_stderr = cleaned_stderr[: m.start()] + cleaned_stderr[m.end() :]
        m_rc = re.search(rf"(?m)^{re.escape(rc_marker_prefix)}(\d+)__\r?\n?", cleaned_stderr)
        if m_rc:
            try:
                true_rc = int(m_rc.group(1))
            except ValueError as exc:
                logging.getLogger(__name__).debug("Failed parsing guest return code marker: %s", exc)
            cleaned_stderr = cleaned_stderr[: m_rc.start()] + cleaned_stderr[m_rc.end() :]
        return GuestExecResult(
            returncode=true_rc,
            stdout=raw_res.stdout,
            stderr=cleaned_stderr,
            truncated=raw_res.truncated,
            timed_out=raw_res.timed_out,
            guest_pid=guest_pid,
        )

    @staticmethod
    def _file_sha256(path: Path, max_bytes: int = 100 * 1024 * 1024) -> str | None:
        if not path.is_file() or path.stat().st_size > max_bytes:
            return None
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def copy_from(
        self,
        guest_path: str,
        host_path: str,
        *,
        timeout_sec: float | None = None,
        recursive: bool = False,
        allowed_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        """Copy a binary or text file/directory from Kali guest to Windows host via GuestControl."""
        g_path = guest_path.strip()
        h_raw = host_path.strip()
        if not g_path or "\x00" in g_path:
            raise ValueError("Invalid guest_path")
        if not h_raw or "\x00" in h_raw:
            raise ValueError("Invalid host_path")
        dst = Path(h_raw).expanduser().resolve(strict=False)
        if allowed_dir is not None:
            base = Path(allowed_dir).expanduser().resolve(strict=False)
            if base not in dst.parents:
                raise ValueError(
                    f"Destination '{dst}' is outside dedicated downloads directory '{base}'"
                )
        with self._auth_args_ctx() as (target, auth):
            if recursive:
                dst.mkdir(parents=True, exist_ok=True)
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)

            timeout = float(timeout_sec or max(60.0, self.config.command_timeout_sec))
            cmd = [self.config.vboxmanage_path, "guestcontrol", target, "copyfrom", *auth]
            if recursive:
                cmd.append("--recursive")
            cmd.extend(["--", g_path, str(dst)])

            proc = subprocess.run(
                cmd,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"VBoxManage copyfrom exit {proc.returncode}").strip()
            raise GuestBridgeError(err)

        size_bytes = dst.stat().st_size if dst.is_file() else None
        return {
            "direction": "guest_to_host",
            "guest_path": g_path,
            "host_path": str(dst),
            "recursive": recursive,
            "size_bytes": size_bytes,
            "sha256": self._file_sha256(dst) if dst.is_file() else None,
        }

    def copy_to(
        self,
        host_path: str,
        guest_path: str,
        *,
        timeout_sec: float | None = None,
        recursive: bool = False,
    ) -> dict[str, Any]:
        """Copy a binary or text file/directory from Windows host to Kali guest via GuestControl."""
        h_raw = host_path.strip()
        g_path = guest_path.strip()
        if not h_raw or "\x00" in h_raw:
            raise ValueError("Invalid host_path")
        if not g_path or "\x00" in g_path:
            raise ValueError("Invalid guest_path")
        src = Path(h_raw).expanduser().resolve()
        if not src.exists():
            raise FileNotFoundError(f"Host path not found: {src}")
        with self._auth_args_ctx() as (target, auth):
            timeout = float(timeout_sec or max(60.0, self.config.command_timeout_sec))
            cmd = [self.config.vboxmanage_path, "guestcontrol", target, "copyto", *auth]
            if recursive:
                cmd.append("--recursive")
            cmd.extend(["--", str(src), g_path])

            proc = subprocess.run(
                cmd,
                check=False,
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or f"VBoxManage copyto exit {proc.returncode}").strip()
            raise GuestBridgeError(err)

        size_bytes = src.stat().st_size if src.is_file() else None
        return {
            "direction": "host_to_guest",
            "host_path": str(src),
            "guest_path": g_path,
            "recursive": recursive,
            "size_bytes": size_bytes,
            "sha256": self._file_sha256(src) if src.is_file() else None,
        }

    def type_unicode_text(self, text: str, press_enter: bool = False) -> GuestExecResult:
        """Safely inject arbitrary Unicode / Arabic text into the active Kali X11 window.

        Uses base64 transport to avoid shell-escaping issues, preferring `xclip` + Ctrl+V
        (most reliable for Arabic/RTL scripts) with fallback to `xdotool type`.
        """
        b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
        enter_cmd = "xdotool key Return" if press_enter else "true"
        script = (
            f"TEXT=$(printf '%s' '{b64}' | base64 -d); "
            "WIN=$(xdotool getactivewindow 2>/dev/null || true); "
            "WPID=$([ -n \"$WIN\" ] && xdotool getwindowpid \"$WIN\" 2>/dev/null || true); "
            "PROC=$([ -n \"$WPID\" ] && ps -p \"$WPID\" -o comm= 2>/dev/null | tr '[:upper:]' '[:lower:]' || true); "
            "PASTE_KEY='ctrl+v'; "
            "case \"$PROC\" in *qterminal*|*terminal*|*xterm*|*konsole*|*alacritty*|*kitty*|*terminator*|*urxvt*|*tilix*) PASTE_KEY='ctrl+shift+v';; esac; "
            "if command -v xclip >/dev/null 2>&1; then "
            "  printf '%s' \"$TEXT\" | xclip -selection clipboard -in >/dev/null 2>&1 && sleep 0.12 && xdotool key --clearmodifiers \"$PASTE_KEY\"; "
            "elif command -v xsel >/dev/null 2>&1; then "
            "  printf '%s' \"$TEXT\" | xsel --clipboard --input >/dev/null 2>&1 && sleep 0.12 && xdotool key --clearmodifiers \"$PASTE_KEY\"; "
            "elif command -v xdotool >/dev/null 2>&1; then "
            "  xdotool type --clearmodifiers --delay 12 -- \"$TEXT\"; "
            "else "
            "  echo 'MISSING_GUI_TOOLS: install xdotool and xclip inside Kali' >&2; exit 127; "
            "fi && "
            f"sleep 0.08 && {enter_cmd}"
        )
        return self.run_shell(script, timeout_sec=15.0, with_gui_env=True)
