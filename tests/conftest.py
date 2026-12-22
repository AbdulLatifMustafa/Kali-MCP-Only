"""Shared pytest fixtures with fake VirtualBox and GuestBridge doubles."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest
from PIL import Image, ImageDraw

from kali_computer_use.audit import AuditLogger
from kali_computer_use.config import AppConfig
from kali_computer_use.guest_bridge import GuestExecResult
from kali_computer_use.session_manager import SessionManager
from kali_computer_use.state import ControlStateStore
from kali_computer_use.vbox_adapter import ScreenInfo, VMInfo


def make_test_png(width: int = 800, height: int = 600, color: tuple[int, int, int] = (40, 20, 70), rect: tuple[int, int, int, int] | None = None) -> bytes:
    img = Image.new("RGB", (width, height), color)
    if rect is not None:
        draw = ImageDraw.Draw(img)
        draw.rectangle(rect, fill=(220, 220, 255))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class FakeVBoxAdapter:
    def __init__(self) -> None:
        self.width = 1920
        self.height = 974
        self.mouse_events: list[tuple[int, int, int, int, int]] = []
        self.scancode_batches: list[list[int]] = []
        self.released_keys = 0
        self.connected = True
        self.frame_color = (40, 20, 70)
        self.frame_rect: tuple[int, int, int, int] | None = None

    def list_vms(self) -> list[dict[str, str]]:
        return [{"name": "Kali-Linux-Purple-2026.3", "uuid": "fake-uuid", "state": "running"}]

    def connect(self) -> VMInfo:
        self.connected = True
        return self.get_vm_info()

    def disconnect(self) -> None:
        self.connected = False

    def get_vm_info(self) -> VMInfo:
        return VMInfo(
            name="Kali-Linux-Purple-2026.3",
            uuid="fake-uuid",
            state="running" if self.connected else "powered_off",
            state_code=6 if self.connected else 1,
            session_state=2,
            session_name="Headless",
            guest_additions_run_level=2,
            guest_additions_version="7.2.16",
            os_type="Linux26_64",
            memory_mb=4096,
            cpus=4,
        )

    def get_screen_info(self, screen_id: int = 0) -> ScreenInfo:
        return ScreenInfo(
            width=self.width,
            height=self.height,
            bits_per_pixel=32,
            origin_x=0,
            origin_y=0,
            guest_monitor_status=1,
            screen_id=screen_id,
            absolute_mouse_supported=True,
            relative_mouse_supported=True,
            session_name="Headless",
            vm_state="running",
        )

    def take_screenshot_png(self, screen_id: int = 0) -> tuple[bytes, int, int]:
        return make_test_png(self.width, self.height, self.frame_color, self.frame_rect), self.width, self.height

    def put_mouse_event_absolute(self, x: int, y: int, dz: int = 0, dw: int = 0, button_state: int = 0) -> tuple[int, int]:
        cx = max(0, min(x, self.width - 1))
        cy = max(0, min(y, self.height - 1))
        self.mouse_events.append((cx, cy, dz, dw, button_state))
        return cx, cy

    def put_scancodes(self, scancodes: list[int], chunk_size: int = 24, delay_sec: float = 0.0) -> int:
        self.scancode_batches.append(list(scancodes))
        return len(scancodes)

    def release_all_keys(self) -> None:
        self.released_keys += 1

    def close(self) -> None:
        pass


class FakeGuestBridge:
    def __init__(self, ready: bool = True) -> None:
        self.ready = ready
        self.commands: list[tuple[str, bool]] = []
        self.unicode_texts: list[tuple[str, bool]] = []
        self._nft_scope: Any | None = None

    def is_configured(self) -> bool:
        return self.ready

    def status_summary(self) -> dict[str, Any]:
        return {
            "channel": "guestcontrol",
            "username_configured": self.ready,
            "password_configured": self.ready,
            "display": ":0",
            "ready": self.ready,
        }

    def run_shell(self, command: str, *, timeout_sec: float | None = None, with_gui_env: bool = False, max_output_bytes: int | None = None) -> GuestExecResult:
        self.commands.append((command, with_gui_env))
        if command == "sudo -n /usr/sbin/nft list table inet kcu_scope" and self._nft_scope is not None:
            tag = self._nft_scope.expected_nftables_comment()
            return GuestExecResult(
                0,
                "table inet kcu_scope {\n"
                "  chain output {\n"
                "    type filter hook output priority filter; policy drop;\n"
                f'    counter packets 0 bytes 0 reject with icmpx admin-prohibited comment "{tag}"\n'
                "  }\n"
                "}\n",
                "",
            )
        if "getactivewindow" in command:
            return GuestExecResult(0, '{"window_id": "12345", "title": "Terminal", "pid": 4242, "process": "qterminal"}', "")
        if "wmctrl -lp" in command:
            return GuestExecResult(0, "0x01200003 0 4242 kali Terminal\n0x01400007 0 5100 kali Firefox\n", "")
        if "nohup" in command:
            return GuestExecResult(0, "9999\n", "")
        if "os.listdir" in command:
            return GuestExecResult(0, '{"path": "/home/kali", "count": 1, "entries": [{"name": "Desktop", "type": "dir", "size": 4096, "mode": "0o755", "mtime": 0}]}', "")
        if "readlines()" in command:
            return GuestExecResult(0, '{"path": "/home/kali/note.txt", "size": 5, "total_lines": 1, "start_line": 1, "end_line": 1, "truncated": false, "content": "hello"}', "")
        if "b64decode" in command and "bytes_written" in command:
            return GuestExecResult(0, '{"path": "/home/kali/out.txt", "bytes_written": 5, "append": false, "total_size": 5}', "")
        if "aW1wb3J0IG9zLCBzeXM7IHByaW50KG9zLnBhdGgucmVhbHBhdGgob3MucGF0aC5leHBhbmR1c2VyKHN5cy5hcmd2WzFdKSkp" in command:
            # Fake resolve_path: return last whitespace-delimited token (unquoted)
            import shlex
            tok = shlex.split(command)[-1]
            return GuestExecResult(0, f"{tok}\n", "")
        if "sha256" in command and "lstat" in command:
            return GuestExecResult(0, '{"path": "/home/kali/note.txt", "exists": true, "size": 5, "type": "file", "sha256": "abc"}', "")
        return GuestExecResult(0, f"OK: {command}\n", "")

    def type_unicode_text(self, text: str, press_enter: bool = False) -> GuestExecResult:
        self.unicode_texts.append((text, press_enter))
        return GuestExecResult(0, "", "")

    def copy_to(self, host_path: str, guest_path: str, **kwargs: Any) -> dict[str, Any]:
        return {"direction": "host_to_guest", "host_path": host_path, "guest_path": guest_path, "size_bytes": 0, "sha256": ""}


@pytest.fixture()
def tmp_config(tmp_path: Path) -> AppConfig:
    return AppConfig(
        vm_name="Kali-Linux-Purple-2026.3",
        vm_uuid="fake-uuid",
        default_permission_level=2,
        data_dir=str(tmp_path / "data"),
        guest_username="kali",
    )


@pytest.fixture()
def fake_vbox() -> FakeVBoxAdapter:
    return FakeVBoxAdapter()


@pytest.fixture()
def fake_guest() -> FakeGuestBridge:
    return FakeGuestBridge(ready=True)


@pytest.fixture()
def session_mgr(tmp_config: AppConfig, fake_vbox: FakeVBoxAdapter, fake_guest: FakeGuestBridge) -> SessionManager:
    state = ControlStateStore(tmp_config.state_file, default_permission_level=2)
    audit = AuditLogger(tmp_config.audit_log_file, max_bytes=65536, backup_count=2)
    mgr = SessionManager(tmp_config, vbox=fake_vbox, guest=fake_guest, state_store=state, audit=audit)
    fake_guest._nft_scope = mgr.scope
    return mgr
