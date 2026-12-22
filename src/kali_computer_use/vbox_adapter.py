"""VirtualBox COM adapter using a dedicated STA worker thread for rock-solid isolation.

Operates directly on VirtualBox's virtual display (IDisplay), USB tablet (IMouse),
and PS/2 keyboard (IKeyboard) in Shared lock mode — works identically in background GUI
and Headless mode without touching Windows input devices or stealing focus.
"""

from __future__ import annotations

import gc
import logging
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from .config import AppConfig

T = TypeVar("T")

BITMAP_FORMAT_PNG = 0x20474E50  # 'PNG ' little-endian
LOCK_TYPE_SHARED = 1

# VirtualBox MachineState enum values
MACHINE_STATE_NAMES: dict[int, str] = {
    0: "null",
    1: "powered_off",
    2: "saved",
    3: "teleported",
    4: "aborted",
    5: "aborted_saved",
    6: "running",
    7: "paused",
    8: "stuck",
    9: "teleporting",
    10: "live_snapshotting",
    11: "starting",
    12: "stopping",
    13: "saving",
    14: "restoring",
    15: "teleporting_paused_vm",
    16: "teleporting_in",
    17: "deleting_snapshot_online",
    18: "deleting_snapshot_paused",
    19: "online_snapshotting",
    20: "restoring_snapshot",
    21: "deleting_snapshot",
    22: "setting_up",
    23: "snapshotting",
}


@dataclass(frozen=True)
class ScreenInfo:
    width: int
    height: int
    bits_per_pixel: int
    origin_x: int
    origin_y: int
    guest_monitor_status: int
    screen_id: int = 0
    absolute_mouse_supported: bool = False
    relative_mouse_supported: bool = False
    session_name: str = ""
    vm_state: str = ""


@dataclass(frozen=True)
class VMInfo:
    name: str
    uuid: str
    state: str
    state_code: int
    session_state: int
    session_name: str
    guest_additions_run_level: int
    guest_additions_version: str
    os_type: str
    memory_mb: int
    cpus: int


def get_vbox_gui_window_state(vm_name: str) -> dict[str, Any]:
    """Read-only Win32 check for the VirtualBox Qt host window of the configured VM (zero COM lock)."""
    if not vm_name:
        return {"found": False, "reason": "vm_name_not_configured"}
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        matches: list[dict[str, Any]] = []

        @ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
        def _enum_cb(hwnd: Any, _lp: Any) -> bool:
            buf = ctypes.create_unicode_buffer(256)
            user32.GetWindowTextW(hwnd, buf, 256)
            title = buf.value
            if vm_name in title and "VirtualBox" in title:
                rect = wintypes.RECT()
                user32.GetWindowRect(hwnd, ctypes.byref(rect))
                matches.append(
                    {
                        "hwnd": int(hwnd),
                        "title": title,
                        "visible": bool(user32.IsWindowVisible(hwnd)),
                        "minimized": bool(user32.IsIconic(hwnd)),
                        "is_foreground": int(user32.GetForegroundWindow()) == int(hwnd),
                        "rect": [int(rect.left), int(rect.top), int(rect.right), int(rect.bottom)],
                    }
                )
            return True

        user32.EnumWindows(_enum_cb, 0)
        if not matches:
            return {"found": False, "vm_name": vm_name}
        return {"found": True, "vm_name": vm_name, **matches[0]}
    except Exception as exc:
        return {"found": False, "vm_name": vm_name, "error": f"{type(exc).__name__}: {exc}"}


def restore_vbox_gui_window(vm_name: str) -> dict[str, Any]:
    """Restore and bring ONLY this VM's VirtualBox Qt window into view (never touches other apps)."""
    state = get_vbox_gui_window_state(vm_name)
    if not state.get("found"):
        return {"restored": False, **state}
    try:
        import ctypes

        user32 = ctypes.windll.user32
        hwnd = int(state["hwnd"])
        was_min = bool(state.get("minimized"))
        user32.ShowWindow(hwnd, 9 if was_min else 5)  # SW_RESTORE / SW_SHOW
        user32.SetForegroundWindow(hwnd)
        after = get_vbox_gui_window_state(vm_name)
        return {
            "restored": was_min,
            "brought_to_front": bool(after.get("visible")) and not bool(after.get("minimized")),
            **after,
        }
    except Exception as exc:
        return {"restored": False, "error": f"{type(exc).__name__}: {exc}", **state}


def set_vbox_gui_window_mode(vm_name: str, mode: str) -> dict[str, Any]:
    """Apply visible / minimized / hidden ONLY to this VM's VirtualBox Qt HWND.

    Never claims `hidden` is true VirtualBox headless mode (`is_true_headless=False`).
    """
    norm = (mode or "").strip().lower()
    if norm not in ("visible", "minimized", "hidden"):
        raise ValueError(f"Unsupported GUI window mode: {mode!r} (expected visible|minimized|hidden)")
    if norm == "visible":
        res = restore_vbox_gui_window(vm_name)
        return {**res, "requested_mode": norm, "is_true_headless": False}

    state = get_vbox_gui_window_state(vm_name)
    if not state.get("found"):
        return {"ok": False, "requested_mode": norm, "is_true_headless": False, **state}
    try:
        import ctypes

        user32 = ctypes.windll.user32
        hwnd = int(state["hwnd"])
        sw_code = 6 if norm == "minimized" else 0  # SW_MINIMIZE / SW_HIDE
        user32.ShowWindow(hwnd, sw_code)
        time.sleep(0.15)
        after = get_vbox_gui_window_state(vm_name)
        return {
            "ok": True,
            "requested_mode": norm,
            "is_true_headless": False,
            "note": "SW_HIDE hides only the Qt window; use VBoxManage startvm --type headless for true headless mode." if norm == "hidden" else "",
            **after,
        }
    except Exception as exc:
        return {"ok": False, "requested_mode": norm, "is_true_headless": False, "error": f"{type(exc).__name__}: {exc}", **state}


class VirtualBoxError(RuntimeError):
    """Raised when a VirtualBox COM or VBoxManage operation fails."""


class VirtualBoxAdapter:
    """Thread-safe VirtualBox controller backed by a dedicated COM STA thread."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="vbox-com")
        self._closed = False
        self._lock = threading.RLock()
        # COM objects live exclusively on the worker thread:
        self._pythoncom = None
        self._win32com = None
        self._vbox = None
        self._machine = None
        self._session = None
        self._console = None
        self._connected_uuid: str = ""
        self._connected_name: str = ""
        self._com_initialized = False

    def _run_on_com(self, fn: Callable[[], T], timeout: float | None = None) -> T:
        if self._closed:
            raise VirtualBoxError("VirtualBoxAdapter is closed")
        fut: Future[T] = self._executor.submit(self._wrap_com_call, fn)
        return fut.result(timeout=timeout or self.config.action_timeout_sec)

    def _wrap_com_call(self, fn: Callable[[], T]) -> T:
        if not self._com_initialized:
            import pythoncom
            import win32com.client

            pythoncom.CoInitialize()
            self._pythoncom = pythoncom
            self._win32com = win32com.client
            self._com_initialized = True
        return fn()

    def _release_session_unlocked(self) -> None:
        if self._session is not None:
            try:
                if getattr(self._session, "State", 0) == 2:  # Locked
                    self._session.UnlockMachine()
            except Exception as exc:
                logging.getLogger(__name__).debug("UnlockMachine failed: %s", exc)
        self._console = None
        self._session = None
        self._machine = None

    def _find_machine_unlocked(self):
        if self._vbox is None:
            self._vbox = self._win32com.Dispatch("VirtualBox.VirtualBox")
        target = self.config.vm_uuid or self.config.vm_name
        if not target:
            raise VirtualBoxError("Neither vm_uuid nor vm_name is configured")
        machine = self._vbox.FindMachine(target)
        return machine

    def _ensure_connected_unlocked(self):
        if self._console is not None and self._machine is not None:
            try:
                state = int(self._machine.State)
                if state == 6:  # running
                    return self._console
            except Exception as exc:
                logging.getLogger(__name__).debug("Existing COM console check failed: %s", exc)
            self._release_session_unlocked()

        machine = self._find_machine_unlocked()
        state_code = int(machine.State)
        if state_code != 6:
            raise VirtualBoxError(
                f"VM '{machine.Name}' is not running (state: {MACHINE_STATE_NAMES.get(state_code, state_code)})"
            )
        session = self._win32com.Dispatch("VirtualBox.Session")
        machine.LockMachine(session, LOCK_TYPE_SHARED)
        self._machine = machine
        self._session = session
        self._console = session.Console
        self._connected_uuid = str(machine.Id)
        self._connected_name = str(machine.Name)
        return self._console

    def list_vms(self) -> list[dict[str, str]]:
        def _op() -> list[dict[str, str]]:
            if self._vbox is None:
                self._vbox = self._win32com.Dispatch("VirtualBox.VirtualBox")
            result: list[dict[str, str]] = []
            for m in self._vbox.Machines:
                sc = int(m.State)
                result.append(
                    {
                        "name": str(m.Name),
                        "uuid": str(m.Id),
                        "state": MACHINE_STATE_NAMES.get(sc, str(sc)),
                    }
                )
            return result

        return self._run_on_com(_op)

    def connect(self) -> VMInfo:
        def _op() -> VMInfo:
            self._release_session_unlocked()
            self._ensure_connected_unlocked()
            return self._build_vm_info_unlocked()

        return self._run_on_com(_op)

    def disconnect(self) -> None:
        if self._closed:
            return

        def _op() -> None:
            self._release_session_unlocked()

        try:
            self._run_on_com(_op, timeout=5.0)
        except Exception as exc:
            logging.getLogger(__name__).debug("disconnect failed: %s", exc)

    def _build_vm_info_unlocked(self) -> VMInfo:
        m = self._machine if self._machine is not None else self._find_machine_unlocked()
        state_code = int(m.State)
        sess_state = int(m.SessionState)
        sess_name = ""
        ga_run_level = 0
        ga_version = ""
        try:
            sess_name = str(m.SessionName or "")
        except Exception as exc:
            logging.getLogger(__name__).debug("Reading SessionName failed: %s", exc)
        if self._console is not None and state_code == 6:
            try:
                guest = self._console.Guest
                ga_run_level = int(guest.AdditionsRunLevel)
                ga_version = str(guest.AdditionsVersion or "")
            except Exception as exc:
                logging.getLogger(__name__).debug("Reading Guest Additions info failed: %s", exc)
        return VMInfo(
            name=str(m.Name),
            uuid=str(m.Id),
            state=MACHINE_STATE_NAMES.get(state_code, str(state_code)),
            state_code=state_code,
            session_state=sess_state,
            session_name=sess_name,
            guest_additions_run_level=ga_run_level,
            guest_additions_version=ga_version,
            os_type=str(m.OSTypeId),
            memory_mb=int(m.MemorySize),
            cpus=int(m.CPUCount),
        )

    def get_vm_info(self) -> VMInfo:
        def _op() -> VMInfo:
            try:
                if self._machine is None:
                    self._machine = self._find_machine_unlocked()
                if int(self._machine.State) == 6 and self._console is None:
                    self._ensure_connected_unlocked()
            except Exception:
                self._release_session_unlocked()
            return self._build_vm_info_unlocked()

        return self._run_on_com(_op)

    def get_screen_info(self, screen_id: int = 0) -> ScreenInfo:
        def _op() -> ScreenInfo:
            console = self._ensure_connected_unlocked()
            disp = console.Display
            w, h, bpp, ox, oy, gst = disp.GetScreenResolution(screen_id)
            mouse = console.Mouse
            return ScreenInfo(
                width=int(w),
                height=int(h),
                bits_per_pixel=int(bpp),
                origin_x=int(ox),
                origin_y=int(oy),
                guest_monitor_status=int(gst),
                screen_id=screen_id,
                absolute_mouse_supported=bool(mouse.AbsoluteSupported),
                relative_mouse_supported=bool(mouse.RelativeSupported),
                session_name=str(getattr(self._machine, "SessionName", "") or ""),
                vm_state=MACHINE_STATE_NAMES.get(int(self._machine.State), "unknown"),
            )

        return self._run_on_com(_op)

    def take_screenshot_png(self, screen_id: int = 0) -> tuple[bytes, int, int]:
        """Capture VM framebuffer directly into PNG bytes without touching Windows screen."""

        def _op() -> tuple[bytes, int, int]:
            console = self._ensure_connected_unlocked()
            disp = console.Display
            w, h, _bpp, _ox, _oy, _gst = disp.GetScreenResolution(screen_id)
            w, h = int(w), int(h)
            if w <= 0 or h <= 0:
                raise VirtualBoxError(f"Invalid guest screen dimensions: {w}x{h}")
            raw = disp.TakeScreenShotToArray(screen_id, w, h, BITMAP_FORMAT_PNG)
            return bytes(raw), w, h

        try:
            return self._run_on_com(_op, timeout=self.config.screenshot_timeout_sec)
        except Exception as com_err:
            # Fallback to VBoxManage CLI screenshotpng
            return self._screenshot_via_cli(screen_id, com_err)

    def _screenshot_via_cli(self, screen_id: int, cause: Exception) -> tuple[bytes, int, int]:
        target = self.config.vm_uuid or self.config.vm_name
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
            tmp_path = Path(tf.name)
        try:
            cmd = [
                self.config.vboxmanage_path,
                "controlvm",
                target,
                "screenshotpng",
                str(tmp_path),
            ]
            if screen_id:
                cmd.append(str(screen_id))
            proc = subprocess.run(
                cmd,
                check=False,
                capture_output=True,
                text=True,
                timeout=self.config.screenshot_timeout_sec,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if proc.returncode != 0 or not tmp_path.is_file():
                raise VirtualBoxError(
                    f"COM screenshot failed ({cause}); CLI fallback failed: {proc.stderr.strip()}"
                )
            data = tmp_path.read_bytes()
            from io import BytesIO

            from PIL import Image

            with Image.open(BytesIO(data)) as im:
                w, h = im.size
            return data, w, h
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError as exc:
                logging.getLogger(__name__).debug("Failed removing temp screenshot %s: %s", tmp_path, exc)

    def put_mouse_event_absolute(
        self,
        x: int,
        y: int,
        dz: int = 0,
        dw: int = 0,
        button_state: int = 0,
    ) -> tuple[int, int]:
        """Move virtual USB tablet to (x, y) and apply button/wheel state."""

        def _op() -> tuple[int, int]:
            console = self._ensure_connected_unlocked()
            disp = console.Display
            w, h, *_ = disp.GetScreenResolution(0)
            w, h = int(w), int(h)
            cx = max(0, min(int(x), w - 1))
            cy = max(0, min(int(y), h - 1))
            mouse = console.Mouse
            if not mouse.AbsoluteSupported:
                raise VirtualBoxError(
                    "VM mouse does not support absolute positioning (ensure usbtablet is enabled)."
                )
            # VirtualBox IMouse.PutMouseEventAbsolute expects 1-based coordinates.
            mouse.PutMouseEventAbsolute(cx + 1, cy + 1, int(dz), int(dw), int(button_state))
            return cx, cy

        return self._run_on_com(_op)

    def put_scancodes(self, scancodes: list[int], chunk_size: int = 2, delay_sec: float = 0.012) -> int:
        """Inject PS/2 Set 1 scancodes directly into the VM's virtual keyboard."""

        def _op() -> int:
            console = self._ensure_connected_unlocked()
            kbd = console.Keyboard
            total = 0
            for idx in range(0, len(scancodes), chunk_size):
                chunk = [int(c) & 0xFF for c in scancodes[idx : idx + chunk_size]]
                sent = kbd.PutScancodes(chunk)
                total += int(sent)
                if idx + chunk_size < len(scancodes) and delay_sec > 0:
                    time.sleep(delay_sec)
            return total

        return self._run_on_com(_op)

    def release_all_keys(self) -> None:
        """Release any held keys inside the VM (called during Emergency Stop)."""

        def _op() -> None:
            if self._console is None:
                self._ensure_connected_unlocked()
            self._console.Keyboard.ReleaseKeys()

        try:
            self._run_on_com(_op, timeout=3.0)
        except Exception as exc:
            logging.getLogger(__name__).debug("release_all_keys failed: %s", exc)

    def get_gui_window_state(self) -> dict[str, Any]:
        """Inspect the VirtualBox Qt host window for this VM only (read-only Win32 EnumWindows)."""
        return get_vbox_gui_window_state(self.config.vm_name or "")

    def ensure_gui_window_visible(self) -> dict[str, Any]:
        """Restore and bring ONLY this VM's VirtualBox Qt window into view (never touches other apps)."""
        return restore_vbox_gui_window(self.config.vm_name or "")

    def set_gui_window_mode(self, mode: str) -> dict[str, Any]:
        """Set host Qt window state to visible, minimized, or hidden (never claims true headless)."""
        return set_vbox_gui_window_mode(self.config.vm_name or "", mode)

    def start_vm(self, mode: str = "headless") -> dict[str, Any]:
        """Start VM cleanly in headless/gui/separate mode; safely attaches if already running."""
        norm = (mode or "headless").strip().lower()
        if norm not in ("headless", "gui", "separate"):
            raise ValueError(f"Unsupported start mode: {mode!r} (expected headless|gui|separate)")
        info = self.get_vm_info()
        if info.state == "running":
            return {
                "ok": True,
                "action": "attached_existing",
                "duplicate_prevented": True,
                "session_name": info.session_name,
                "is_headless": info.session_name.lower() == "headless",
                "vm_state": info.state,
            }
        target = self.config.vm_uuid or self.config.vm_name
        proc = subprocess.run(
            [self.config.vboxmanage_path, "startvm", target, "--type", norm],
            check=False,
            capture_output=True,
            text=True,
            timeout=60.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            return {
                "ok": False,
                "action": "start_failed",
                "requested_mode": norm,
                "stderr": (proc.stderr or proc.stdout).strip(),
            }
        self.disconnect()
        time.sleep(1.0)
        after = self.get_vm_info()
        return {
            "ok": after.state == "running",
            "action": f"started_{norm}",
            "session_name": after.session_name,
            "is_headless": after.session_name.lower() == "headless",
            "vm_state": after.state,
            "stdout": proc.stdout.strip(),
        }

    def pause_vm(self) -> dict[str, Any]:
        target = self.config.vm_uuid or self.config.vm_name
        proc = subprocess.run(
            [self.config.vboxmanage_path, "controlvm", target, "pause"],
            check=False, capture_output=True, text=True, timeout=15.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return {"ok": proc.returncode == 0, "action": "pause", "stderr": proc.stderr.strip()}

    def resume_vm(self) -> dict[str, Any]:
        target = self.config.vm_uuid or self.config.vm_name
        proc = subprocess.run(
            [self.config.vboxmanage_path, "controlvm", target, "resume"],
            check=False, capture_output=True, text=True, timeout=15.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return {"ok": proc.returncode == 0, "action": "resume", "stderr": proc.stderr.strip()}

    def get_session_diagnostics(self) -> dict[str, Any]:
        """Return complete VirtualBox session & host-window independence diagnostics."""
        info = self.get_vm_info()
        gui = self.get_gui_window_state()
        sc = None
        if info.state == "running":
            try:
                sc = self.get_screen_info()
            except Exception:
                sc = None
        sess_l = (info.session_name or "").lower()
        return {
            "vm_name": info.name,
            "vm_uuid": info.uuid,
            "vm_state": info.state,
            "session_state": info.session_state,
            "session_name": info.session_name,
            "is_true_headless": sess_l == "headless",
            "is_gui_session": "gui" in sess_l,
            "guest_additions_run_level": info.guest_additions_run_level,
            "guest_additions_version_reported": info.guest_additions_version,
            "gui_window": gui,
            "screen": (
                {
                    "width": sc.width,
                    "height": sc.height,
                    "bpp": sc.bits_per_pixel,
                    "absolute_mouse_supported": sc.absolute_mouse_supported,
                    "relative_mouse_supported": sc.relative_mouse_supported,
                }
                if sc is not None
                else None
            ),
            "com_framebuffer_capture_independent_of_windows_screen": True,
        }

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return

            def _cleanup() -> None:
                self._release_session_unlocked()
                self._vbox = None
                gc.collect()
                if self._com_initialized and self._pythoncom is not None:
                    try:
                        self._pythoncom.CoUninitialize()
                    except Exception as exc:
                        logging.getLogger(__name__).debug("CoUninitialize failed: %s", exc)
                    self._com_initialized = False

            try:
                self._executor.submit(_cleanup).result(timeout=5.0)
            except Exception as exc:
                logging.getLogger(__name__).debug("COM cleanup timed out/failed: %s", exc)
            self._closed = True
            self._executor.shutdown(wait=False)
