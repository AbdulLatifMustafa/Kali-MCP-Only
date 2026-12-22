"""Permission system implementing Levels 1-4 and destructive operation detection."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import shlex
from collections.abc import Callable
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
    "kali_learn_feedback": 3,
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
    "/root/.gnupg/",
    "/root/.local/bin/",
    "/root/.config/autostart/",
    "/root/.config/systemd/",
    "/var/spool/cron/",
    "/var/spool/anacron/",
    "/var/spool/at/",
)
_SENSITIVE_WRITE_SUBPATHS = (
    "/.ssh/",
    "/.gnupg/",
    "/.config/autostart/",
    "/.config/systemd/",
    "/.config/fish/",
    "/.local/bin/",
    "/.local/share/applications/",
    "/.git/hooks/",
)
_SENSITIVE_WRITE_BASENAMES = frozenset({
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile",
    ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout",
    ".cshrc", ".tcshrc", ".kshrc", ".shrc",
    ".pam_environment", ".xinitrc", ".xsession", ".xprofile",
    ".netrc", "authorized_keys", "crontab",
})

# Strict read-only command allowlist (fail-closed: anything not matched requires Level 4 approval).
# Using an allowlist avoids blacklist bypasses such as `find -exec rm`, `xargs rm`,
# `python -c shutil.rmtree`, `cp x /etc/shadow`, `truncate`, shell wrappers, etc.
_SAFE_BIN_DIRS = frozenset({"", "/bin", "/usr/bin", "/sbin", "/usr/sbin"})

_READ_ONLY_SIMPLE_CMDS = frozenset({
    "whoami", "id", "uname", "pwd", "uptime", "arch", "nproc",
    "ls", "stat", "file", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep",
    "echo", "df", "du", "free", "ps", "which", "readlink", "realpath",
    "basename", "dirname", "true", "false",
})

_APT_READ_ONLY = frozenset({"list", "search", "show", "policy", "depends", "rdepends"})
_SYSTEMCTL_READ_ONLY = frozenset({
    "status", "is-active", "is-enabled", "is-failed", "show",
    "list-units", "list-unit-files",
})
_DPKG_READ_ONLY = frozenset({"-l", "--list", "-s", "--status", "-L", "--listfiles", "-S", "--search"})
_IPTABLES_SAFE_FLAGS = frozenset({"-L", "--list", "-S", "--list-rules"})
_IPTABLES_UNSAFE_FLAGS = frozenset({
    "-F", "--flush", "-X", "--delete-chain", "-A", "--append", "-D", "--delete",
    "-I", "--insert", "-R", "--replace", "-N", "--new-chain", "-P", "--policy",
    "-Z", "--zero", "-E", "--rename-chain",
})

# Minimal allowlist of GUI apps without built-in shell/macro execution or file-launching menus.
# Removed after audit:
#   geany (built-in terminal & Build/Execute), thunar (file manager launches scripts/desktop files),
#   libreoffice (macros/Python execution), firefox/firefox-esr/chromium (browsers: DevTools/file:///downloads).
ALLOWED_GUI_APPS = frozenset({
    "mousepad",
    "evince",
    "ristretto",
    "galculator",
})


def classify_open_application(application: str, args: Any = None) -> tuple[int, str | None]:
    """Return (required_level, reason) for launching a GUI application.

    Fails closed: only bare allowlisted GUI names with NO args and NO path separators stay Level 2.
    """
    app = (application or "").strip()
    if not app:
        return 4, "empty application name"
    if "/" in app or "\\" in app or ".." in app:
        return 4, f"application path not allowed at Level 2 ({app})"
    arg_list = list(args) if isinstance(args, (list, tuple)) else ([args] if args else [])
    if arg_list:
        return 4, f"application arguments not allowed at Level 2 ({app} {arg_list})"
    if app.lower() not in ALLOWED_GUI_APPS:
        return 4, f"application '{app}' is not in the Level 2 GUI allowlist"
    return 2, None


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


def _has_shell_metachar(command: str) -> str | None:
    """Detect unquoted chaining, redirection, newline, or command substitution."""
    in_single = False
    in_double = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "\\" and not in_single:
            return "shell escape character"
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if in_single:
            i += 1
            continue
        if ch in ("\n", "\r"):
            return "newline in command"
        if ch == "`":
            return "command substitution (backtick)"
        if ch == "$" and i + 1 < n and command[i + 1] in ("(", "{"):
            return "shell expansion/substitution"
        if not in_double and ch in (";", "|", "&", ">", "<", "(", ")"):
            return f"shell control operator ({ch})"
        i += 1
    if in_single or in_double:
        return "unterminated quote"
    return None


def _is_read_only_allowlisted(tokens: list[str]) -> tuple[bool, str | None]:
    raw_exe = tokens[0]
    if "/" in raw_exe:
        dir_part, exe = raw_exe.rsplit("/", 1)
    else:
        dir_part, exe = "", raw_exe
    if dir_part not in _SAFE_BIN_DIRS:
        return False, f"non-standard executable path ({raw_exe})"
    exe_low = exe.lower()
    args = tokens[1:]

    if exe_low in _READ_ONLY_SIMPLE_CMDS:
        return True, None

    if exe_low in ("apt", "apt-cache"):
        if args and args[0].lower() in _APT_READ_ONLY:
            return True, None
        return False, f"apt subcommand not in read-only allowlist ({args[0] if args else 'none'})"

    if exe_low == "dpkg":
        if args and args[0] in _DPKG_READ_ONLY:
            return True, None
        return False, "dpkg flags not in read-only allowlist"

    if exe_low == "systemctl":
        if args and args[0].lower() in _SYSTEMCTL_READ_ONLY:
            return True, None
        return False, f"systemctl subcommand not in read-only allowlist ({args[0] if args else 'none'})"

    if exe_low == "service":
        if len(args) == 2 and args[1].lower() == "status":
            return True, None
        return False, "service action not in read-only allowlist"

    if exe_low == "sudo":
        if args in (["-l"], ["--list"], ["-v"], ["-n", "true"]):
            return True, None
        return False, "privilege escalation (sudo)"

    if exe_low in ("iptables", "ip6tables"):
        if any(a in _IPTABLES_UNSAFE_FLAGS for a in args):
            return False, "firewall/network configuration"
        if any(a in _IPTABLES_SAFE_FLAGS for a in args):
            return True, None
        return False, "iptables flags not in read-only allowlist"

    if exe_low == "ufw":
        if args and args[0].lower() == "status":
            return True, None
        return False, "firewall/network configuration (ufw)"

    if exe_low == "nft":
        if args and args[0].lower() == "list":
            return True, None
        return False, "firewall/network configuration (nft)"

    if exe_low == "firewall-cmd":
        if args and all(
            a.startswith(("--list-", "--get-", "--state", "--zone="))
            for a in args
        ):
            return True, None
        return False, "firewall/network configuration (firewall-cmd)"

    return False, f"command '{exe}' is not in the read-only allowlist"


def classify_command(command: str) -> tuple[int, str | None]:
    """Return (required_level, sensitive_reason) using a strict read-only allowlist.

    Fails closed: anything outside the small read-only allowlist requires Level 4 approval.
    """
    stripped = (command or "").strip()
    if not stripped:
        return 4, "empty command"
    meta_err = _has_shell_metachar(stripped)
    if meta_err:
        return 4, f"command requires Level 4 approval ({meta_err})"
    try:
        tokens = shlex.split(stripped, posix=True)
    except ValueError as exc:
        return 4, f"unparseable command ({exc})"
    if not tokens:
        return 4, "empty command"
    allowed, reason = _is_read_only_allowlisted(tokens)
    if allowed:
        return 3, None
    return 4, reason or "command not in read-only allowlist"


def format_approval_summary(tool_name: str, params: dict[str, Any], params_sha256: str) -> str:
    """Build a human-auditable summary showing tool name, all parameters, sizes, and SHA-256 hashes."""
    display: dict[str, Any] = {}
    for k, v in sorted((params or {}).items()):
        if k == "content" and isinstance(v, str):
            raw = v.encode("utf-8", errors="replace")
            display["content_size"] = len(raw)
            display["content_sha256"] = hashlib.sha256(raw).hexdigest()
        else:
            display[k] = v
    body = json.dumps(display, sort_keys=True, ensure_ascii=False, default=str)
    return f"{tool_name} | sha256={params_sha256} | params={body}"


_SECRET_READ_PREFIXES = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/ssl/private",
    "/root/.ssh",
    "/root/.gnupg",
    "/root/.aws",
    "/root/.kube",
    "/root/.docker",
)
_SECRET_READ_SUBPATHS = (
    "/.ssh/",
    "/.gnupg/",
    "/.aws/",
    "/.kube/",
    "/.docker/config.json/",
)
_SECRET_READ_BASENAME_RE = re.compile(
    r"^(?:\.env(?:\..*)?|\.netrc|\.git-credentials|\.npmrc|\.pypirc|"
    r"id_(?:rsa|ed25519|ecdsa|dsa)(?:\..+)?|"
    r".*\.(?:pem|key|p12|pfx)|"
    r".*(?:secret|token|password|passwd|credential).*)$",
    re.IGNORECASE,
)
_BROAD_CONTENT_SEARCH_ROOTS = frozenset({"/", "/etc", "/root", "/home", "/proc"})


def classify_read_path(path: str, *, content_search: bool = False) -> tuple[int, str | None]:
    """Return (required_level, reason) for guest read/search/copy_from paths.

    Returns (4, reason) for secret locations (keys, shadow, tokens, env files, proc environ,
    or broad content search over system roots); returns (1, None) otherwise.
    """
    raw = (path or "").replace("\\", "/").strip()
    if not raw or "\x00" in raw:
        return 4, "invalid read path"
    norm = (
        posixpath.normpath(raw)
        if raw.startswith("/")
        else posixpath.normpath("/" + raw[2:])
        if raw.startswith("~/")
        else raw
    )
    low = norm.lower()
    if not raw.startswith("/") and not raw.startswith("~"):
        return 4, f"relative read path requires Level 4 approval ({raw})"
    for prefix in _SECRET_READ_PREFIXES:
        if low == prefix or low.startswith(prefix + "/"):
            return 4, f"read of secret path ({prefix})"
    if re.match(r"^/proc/[^/]+/environ$", low):
        return 4, "read of process environment (/proc/*/environ)"
    padded = low if low.endswith("/") else low + "/"
    for sub in _SECRET_READ_SUBPATHS:
        if sub in padded:
            return 4, f"read of secret user path ({sub.strip('/')})"
    base = posixpath.basename(low)
    if base and _SECRET_READ_BASENAME_RE.match(base):
        return 4, f"read of potential secret file ({base})"
    if content_search and (
        low in _BROAD_CONTENT_SEARCH_ROOTS
        or re.fullmatch(r"/home/[^/]+", low)
    ):
        return 4, f"broad content search on sensitive root ({norm})"
    return 1, None


def classify_write_path(path: str) -> tuple[int, str | None]:
    """Return (required_level, sensitive_reason) for a guest filesystem write (traversal-safe)."""
    raw = (path or "").replace("\\", "/").strip()
    if not raw or "\x00" in raw:
        return 4, "invalid write path"
    norm = posixpath.normpath(raw) if raw.startswith("/") else posixpath.normpath("/" + raw[2:]) if raw.startswith("~/") else raw
    low = norm.lower()
    for prefix in _SENSITIVE_WRITE_PREFIXES:
        if low.startswith(prefix) or low == prefix.rstrip("/"):
            return 4, f"write to sensitive system path ({prefix})"
    if not raw.startswith("/") and not raw.startswith("~"):
        return 4, f"relative write path requires Level 4 approval ({raw})"
    padded = low if low.endswith("/") else low + "/"
    for sub in _SENSITIVE_WRITE_SUBPATHS:
        if sub in padded:
            return 4, f"write to sensitive user execution/access path ({sub.strip('/')})"
    base = posixpath.basename(low)
    if base in _SENSITIVE_WRITE_BASENAMES or base.endswith(".desktop"):
        return 4, f"write to sensitive executable/persistence file ({base})"
    return 3, None


_TERMINAL_PROCESS_NAMES = frozenset({
    "qterminal", "terminal", "xfce4-terminal", "gnome-terminal", "gnome-terminal-server",
    "mate-terminal", "lxterminal", "xterm", "uxterm", "konsole", "alacritty", "kitty",
    "terminator", "urxvt", "rxvt", "tilix", "wezterm", "st", "foot", "eterm", "sakura",
    "terminology", "guake", "yakuake", "tilda", "cool-retro-term", "bash", "zsh", "sh",
    "fish", "tmux", "screen",
})
_TERMINAL_TITLE_RE = re.compile(
    r"\b(?:qterminal|terminal|xfce4-terminal|gnome-terminal|xterm|konsole|alacritty|kitty|terminator|tilix|bash|zsh|tmux|console|shell)\b|(?:root|kali)@",
    re.IGNORECASE,
)


_KEY_ALIASES = {
    "control": "ctrl",
    "lctrl": "ctrl",
    "rctrl": "ctrl",
    "lalt": "alt",
    "ralt": "alt",
    "lshift": "shift",
    "rshift": "shift",
    "meta": "super",
    "win": "super",
    "cmd": "super",
    "command": "super",
    "super_l": "super",
    "super_r": "super",
}
_DANGEROUS_HOTKEY_CHORDS = frozenset({
    frozenset({"ctrl", "alt", "t"}),
    frozenset({"ctrl", "shift", "t"}),
    frozenset({"alt", "f2"}),
    frozenset({"alt", "f3"}),
    frozenset({"ctrl", "v"}),
    frozenset({"ctrl", "shift", "v"}),
    frozenset({"shift", "insert"}),
    frozenset({"ctrl", "alt", "del"}),
    frozenset({"ctrl", "alt", "delete"}),
})


def is_dangerous_hotkey(keys: list[str] | tuple[str, ...]) -> tuple[bool, str | None]:
    """Flag shortcuts that open launchers/terminals/run-dialogs, switch VTs, or paste clipboard."""
    norm = {_KEY_ALIASES.get(str(k).strip().lower(), str(k).strip().lower()) for k in keys if str(k).strip()}
    if not norm:
        return True, "empty hotkey"
    if "super" in norm:
        return True, f"launcher shortcut ({'+'.join(sorted(norm))})"
    chord = frozenset(norm)
    if chord in _DANGEROUS_HOTKEY_CHORDS:
        return True, f"launcher/terminal/paste shortcut ({'+'.join(sorted(norm))})"
    if {"ctrl", "alt"}.issubset(norm) and any(re.fullmatch(r"f([1-9]|1[0-2])", k) for k in norm):
        return True, f"virtual-terminal switch shortcut ({'+'.join(sorted(norm))})"
    return False, None


def _has_non_ascii_text(text: str) -> bool:
    return any(ord(ch) > 127 for ch in text)


def is_terminal_or_unknown_window(info: dict[str, Any] | None) -> tuple[bool, str | None]:
    """Return (requires_level4, reason) for keyboard/paste targeting a window.

    Fails closed: if window info is missing, errored, or unidentified, returns (True, reason).
    """
    if not isinstance(info, dict):
        return True, "focused window could not be identified"
    if info.get("error"):
        return True, f"focused window lookup error ({info['error']})"
    proc = str(info.get("process") or "").strip().lower()
    title = str(info.get("title") or "").strip()
    win_id = info.get("window_id")
    if not proc and not title:
        return True, "focused window could not be identified (empty process/title)"
    if not win_id and not proc:
        return True, "focused window could not be identified (no window_id)"
    proc_base = proc.rsplit("/", 1)[-1]
    if proc_base in _TERMINAL_PROCESS_NAMES or any(t in proc_base for t in ("terminal", "xterm", "konsole", "alacritty", "kitty", "urxvt", "tilix")):
        return True, f"focused window is a terminal ({proc or title})"
    if title and _TERMINAL_TITLE_RE.search(title):
        return True, f"focused window appears to be a terminal ({title})"
    return False, None


class PermissionManager:
    """Enforces Levels 1-4 and explicit human approval gates."""

    def __init__(
        self,
        state_store: ControlStateStore,
        active_window_fn: Callable[[], dict[str, Any] | None] | None = None,
        resolve_guest_path_fn: Callable[[str], str] | None = None,
    ) -> None:
        self.state_store = state_store
        self.active_window_fn = active_window_fn
        self.resolve_guest_path_fn = resolve_guest_path_fn

    def _resolve_and_classify_write(self, path: str) -> tuple[int, str | None]:
        lvl, reason = classify_write_path(path)
        if lvl == 4:
            return lvl, reason
        if self.resolve_guest_path_fn is not None:
            try:
                resolved = str(self.resolve_guest_path_fn(path) or "").strip()
            except Exception as exc:
                return 4, f"could not resolve guest path '{path}' ({exc})"
            if not resolved or not resolved.startswith("/"):
                return 4, f"guest path resolution returned invalid path for '{path}'"
            return classify_write_path(resolved)
        return lvl, reason

    def _resolve_and_classify_read(self, path: str, *, default_level: int, content_search: bool = False) -> tuple[int, str | None]:
        lvl, reason = classify_read_path(path, content_search=content_search)
        if lvl == 4:
            return 4, reason
        if self.resolve_guest_path_fn is not None:
            try:
                resolved = str(self.resolve_guest_path_fn(path) or "").strip()
            except Exception as exc:
                return 4, f"could not resolve guest path '{path}' ({exc})"
            if not resolved or not resolved.startswith("/"):
                return 4, f"guest path resolution returned invalid path for '{path}'"
            r_lvl, r_reason = classify_read_path(resolved, content_search=content_search)
            if r_lvl == 4:
                return 4, r_reason
        return default_level, None

    def _check_active_window_for_input(self, action_label: str) -> tuple[bool, str | None]:
        if self.active_window_fn is None:
            return True, f"{action_label}: focused window cannot be verified (fail-closed)"
        try:
            info = self.active_window_fn()
        except Exception as exc:
            return True, f"{action_label}: focused window check failed ({exc})"
        is_term_or_unk, why = is_terminal_or_unknown_window(info)
        if is_term_or_unk:
            return True, f"{action_label}: {why}"
        return False, None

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
            required_level, sensitive_reason = self._resolve_and_classify_write(target_path)
        elif tool_name == "kali_copy_to":
            target_path = str(params.get("guest_path", ""))
            required_level, sensitive_reason = self._resolve_and_classify_write(target_path)
        elif tool_name == "kali_read_file":
            target_path = str(params.get("path", ""))
            required_level, sensitive_reason = self._resolve_and_classify_read(target_path, default_level=1)
        elif tool_name == "kali_search_files":
            target_path = str(params.get("path", ""))
            required_level, sensitive_reason = self._resolve_and_classify_read(
                target_path,
                default_level=1,
                content_search=bool(params.get("content_search", False)),
            )
        elif tool_name == "kali_copy_from":
            target_path = str(params.get("guest_path", ""))
            required_level, sensitive_reason = self._resolve_and_classify_read(target_path, default_level=3)
        elif tool_name == "kali_type_text":
            txt = str(params.get("text", ""))
            if _has_non_ascii_text(txt):
                required_level, sensitive_reason = 4, "kali_type_text: Unicode typing uses X11 clipboard paste"
            else:
                need_l4, why = self._check_active_window_for_input(tool_name)
                if need_l4:
                    required_level, sensitive_reason = 4, why
        elif tool_name == "kali_press_key":
            raw_key = str(params.get("key", ""))
            parts = [p.strip() for p in raw_key.split("+") if p.strip()]
            bad_hk, hk_why = is_dangerous_hotkey(parts) if len(parts) > 1 or parts and _KEY_ALIASES.get(parts[0].lower(), parts[0].lower()) == "super" else (False, None)
            if bad_hk:
                required_level, sensitive_reason = 4, f"kali_press_key: {hk_why}"
            else:
                need_l4, why = self._check_active_window_for_input(tool_name)
                if need_l4:
                    required_level, sensitive_reason = 4, why
        elif tool_name == "kali_hotkey":
            keys = params.get("keys") or []
            bad_hk, hk_why = is_dangerous_hotkey([str(k) for k in keys] if isinstance(keys, (list, tuple)) else [str(keys)])
            if bad_hk:
                required_level, sensitive_reason = 4, f"kali_hotkey: {hk_why}"
            else:
                need_l4, why = self._check_active_window_for_input(tool_name)
                if need_l4:
                    required_level, sensitive_reason = 4, why
        elif tool_name in ("kali_mouse_click", "kali_mouse_double_click", "kali_mouse_drag"):
            btn = str(params.get("button", "left")).strip().lower()
            if btn in ("middle", "right"):
                need_l4, why = self._check_active_window_for_input(f"{tool_name} ({btn} click/paste)")
                if need_l4:
                    required_level, sensitive_reason = 4, why
        elif tool_name == "kali_run_batch":
            focus_changed = False
            focus_target_terminal = False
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
                    lvl, reason = classify_open_application(app, step.get("args"))
                    if lvl == 4:
                        required_level, sensitive_reason = 4, f"batch open_app: {reason}"
                        break
                    focus_changed = True
                    if app.lower() in _TERMINAL_PROCESS_NAMES or _TERMINAL_TITLE_RE.search(app):
                        focus_target_terminal = True
                elif stype in ("mouse_click", "mouse_double_click", "mouse_drag"):
                    focus_changed = True
                    btn = str(step.get("button", "left")).strip().lower()
                    if btn in ("middle", "right"):
                        need_l4, why = self._check_active_window_for_input(f"batch {stype} ({btn} click/paste)")
                        if need_l4:
                            required_level, sensitive_reason = 4, why
                            break
                elif stype == "focus_window":
                    ident = str(step.get("window_identifier", "")).strip()
                    focus_changed = True
                    if _TERMINAL_TITLE_RE.search(ident):
                        focus_target_terminal = True
                elif stype in ("type_text", "press_key", "hotkey"):
                    prior_focus_changed = focus_changed
                    if stype == "type_text" and _has_non_ascii_text(str(step.get("text", ""))):
                        required_level, sensitive_reason = 4, "batch type_text: Unicode typing uses X11 clipboard paste"
                        break
                    if stype == "hotkey":
                        keys = step.get("keys") or []
                        bad_hk, hk_why = is_dangerous_hotkey([str(k) for k in keys] if isinstance(keys, (list, tuple)) else [str(keys)])
                        if bad_hk:
                            required_level, sensitive_reason = 4, f"batch hotkey: {hk_why}"
                            break
                        focus_changed = True
                    elif stype == "press_key":
                        raw_key = str(step.get("key", ""))
                        parts = [p.strip() for p in raw_key.split("+") if p.strip()]
                        if (len(parts) > 1 or (parts and _KEY_ALIASES.get(parts[0].lower(), parts[0].lower()) == "super")):
                            bad_hk, hk_why = is_dangerous_hotkey(parts)
                            if bad_hk:
                                required_level, sensitive_reason = 4, f"batch press_key: {hk_why}"
                                break
                    if focus_target_terminal:
                        required_level, sensitive_reason = 4, f"batch {stype} after focusing terminal"
                        break
                    if prior_focus_changed:
                        required_level, sensitive_reason = 4, f"batch {stype} after window change (target unverified)"
                        break
                    need_l4, why = self._check_active_window_for_input(f"batch {stype}")
                    if need_l4:
                        required_level, sensitive_reason = 4, why
                        break
        elif tool_name == "kali_open_application":
            app = str(params.get("application", "")).strip()
            lvl, reason = classify_open_application(app, params.get("args"))
            if lvl == 4:
                required_level = 4
                sensitive_reason = reason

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
            summary = format_approval_summary(tool_name, params, params_hash)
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
        summary = format_approval_summary(tool_name, params, params_hash)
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
