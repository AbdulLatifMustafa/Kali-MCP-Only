"""Isolated virtual mouse & keyboard controller with E-Stop checks and Arabic/Unicode support."""

from __future__ import annotations

import logging
import time
from typing import Any, Literal

from .config import AppConfig
from .guest_bridge import GuestBridge
from .scancodes import (
    combo_to_scancodes,
    has_non_ascii,
    key_to_make_break,
    text_to_scancodes,
)
from .state import ControlStateStore
from .vbox_adapter import VirtualBoxAdapter

BUTTON_MASKS: dict[str, int] = {
    "left": 0x01,
    "right": 0x02,
    "middle": 0x04,
}


class InputController:
    """Delivers mouse and keyboard events strictly inside the Kali VM."""

    def __init__(
        self,
        config: AppConfig,
        vbox: VirtualBoxAdapter,
        guest: GuestBridge,
        state_store: ControlStateStore,
    ) -> None:
        self.config = config
        self.vbox = vbox
        self.guest = guest
        self.state_store = state_store

    def _sleep_guard(self, seconds: float) -> None:
        """Sleep in small chunks so Emergency Stop interrupts long actions promptly."""
        deadline = time.monotonic() + max(0.0, seconds)
        while time.monotonic() < deadline:
            self.state_store.assert_can_act()
            remaining = deadline - time.monotonic()
            time.sleep(min(0.05, remaining))

    def move_mouse(self, x: int, y: int) -> dict[str, Any]:
        self.state_store.assert_can_act()
        cx, cy = self.vbox.put_mouse_event_absolute(x, y, 0, 0, 0)
        return {"x": cx, "y": cy}

    def click(
        self,
        x: int,
        y: int,
        button: Literal["left", "right", "middle"] = "left",
        clicks: int = 1,
    ) -> dict[str, Any]:
        if button not in BUTTON_MASKS:
            raise ValueError(f"Unsupported mouse button: {button!r}")
        clicks = max(1, min(int(clicks), 3))
        mask = BUTTON_MASKS[button]

        self.state_store.assert_can_act()
        cx, cy = self.vbox.put_mouse_event_absolute(x, y, 0, 0, 0)
        self._sleep_guard(0.03)
        for i in range(clicks):
            self.state_store.assert_can_act()
            self.vbox.put_mouse_event_absolute(cx, cy, 0, 0, mask)
            self._sleep_guard(0.04)
            self.vbox.put_mouse_event_absolute(cx, cy, 0, 0, 0)
            if i + 1 < clicks:
                self._sleep_guard(0.08)
        return {"x": cx, "y": cy, "button": button, "clicks": clicks}

    def scroll(
        self,
        x: int | None = None,
        y: int | None = None,
        dx: int = 0,
        dy: int = 0,
    ) -> dict[str, Any]:
        self.state_store.assert_can_act()
        if x is not None and y is not None:
            cx, cy = self.vbox.put_mouse_event_absolute(x, y, 0, 0, 0)
            self._sleep_guard(0.03)
        else:
            info = self.vbox.get_screen_info()
            cx, cy = info.width // 2, info.height // 2

        # VirtualBox IMouse uses dz for vertical wheel and dw for horizontal wheel.
        # Clamp per-step scroll magnitude to avoid runaway scrolling.
        steps_v = max(-20, min(20, int(dy)))
        steps_h = max(-20, min(20, int(dx)))
        self.vbox.put_mouse_event_absolute(cx, cy, steps_v, steps_h, 0)
        return {"x": cx, "y": cy, "dx": steps_h, "dy": steps_v}

    def drag(
        self,
        start_x: int,
        start_y: int,
        end_x: int,
        end_y: int,
        button: Literal["left", "right", "middle"] = "left",
        steps: int = 12,
    ) -> dict[str, Any]:
        if button not in BUTTON_MASKS:
            raise ValueError(f"Unsupported mouse button: {button!r}")
        mask = BUTTON_MASKS[button]
        steps = max(2, min(int(steps), 40))

        self.state_store.assert_can_act()
        sx, sy = self.vbox.put_mouse_event_absolute(start_x, start_y, 0, 0, 0)
        self._sleep_guard(0.04)
        self.vbox.put_mouse_event_absolute(sx, sy, 0, 0, mask)
        self._sleep_guard(0.05)

        ex, ey = sx, sy
        try:
            for i in range(1, steps + 1):
                self.state_store.assert_can_act()
                ix = round(sx + (end_x - sx) * (i / steps))
                iy = round(sy + (end_y - sy) * (i / steps))
                ex, ey = self.vbox.put_mouse_event_absolute(ix, iy, 0, 0, mask)
                self._sleep_guard(0.02)
        finally:
            # Always release mouse button even if interrupted by Emergency Stop
            try:
                self.vbox.put_mouse_event_absolute(ex, ey, 0, 0, 0)
            except Exception as exc:
                logging.getLogger(__name__).debug("Failed to release mouse button in finally: %s", exc)

        return {"start": [sx, sy], "end": [ex, ey], "button": button, "steps": steps}

    def release_all_buttons(self) -> dict[str, Any]:
        """Safety release ensuring no mouse button remains stuck after error or E-Stop."""
        info = self.vbox.get_screen_info()
        cx, cy = self.vbox.put_mouse_event_absolute(info.width // 2, info.height // 2, 0, 0, 0)
        return {"released": True, "x": cx, "y": cy}

    def release_all_modifiers(self) -> dict[str, Any]:
        """Send break scancodes for Shift/Ctrl/Alt/Super so no modifier key stays latched."""
        breaks = [0xAA, 0xB6, 0x9D, 0xE0, 0x9D, 0xB8, 0xE0, 0xB8, 0xE0, 0xDB]
        try:
            self.vbox.put_scancodes(breaks)
            return {"released": True, "codes_sent": len(breaks)}
        except Exception as exc:
            return {"released": False, "error": str(exc)}

    def type_text(self, text: str, press_enter: bool = False) -> dict[str, Any]:
        self.state_store.assert_can_act()
        if not text and not press_enter:
            return {"method": "noop", "length": 0, "unicode": False}

        if has_non_ascii(text):
            if not self.guest.is_configured():
                raise ValueError(
                    "Unicode/Arabic text requires the GuestControl bridge (xdotool + xclip inside Kali). "
                    f"Configure '{self.config.guest_password_env}' locally on Windows first."
                )
            res = self.guest.type_unicode_text(text, press_enter=press_enter)
            if res.returncode != 0:
                raise RuntimeError(
                    f"Unicode typing failed (rc={res.returncode}): {res.stderr.strip() or res.stdout.strip()}"
                )
            return {
                "method": "guestcontrol_unicode",
                "length": len(text),
                "unicode": True,
                "press_enter": press_enter,
            }

        codes = text_to_scancodes(text)
        # Send in tiny chunks checking E-Stop between chunks to avoid Linux PS/2 atkbd drops
        batch_size = 4
        sent = 0
        for idx in range(0, len(codes), batch_size):
            self.state_store.assert_can_act()
            sent += self.vbox.put_scancodes(codes[idx : idx + batch_size], chunk_size=2, delay_sec=0.015)
        if press_enter:
            self._sleep_guard(0.06)
            mk, br = key_to_make_break("enter")
            sent += self.vbox.put_scancodes(mk + br, chunk_size=2, delay_sec=0.015)
        return {
            "method": "vbox_scancodes",
            "length": len(text),
            "scancodes_sent": sent,
            "unicode": False,
            "press_enter": press_enter,
        }

    def press_key(self, key: str, count: int = 1) -> dict[str, Any]:
        self.state_store.assert_can_act()
        count = max(1, min(int(count), 20))
        parts = [p.strip() for p in key.split("+") if p.strip()]
        if len(parts) > 1:
            return self.hotkey(parts)
        mk, br = key_to_make_break(parts[0])
        codes = mk + br
        total_sent = 0
        for _ in range(count):
            self.state_store.assert_can_act()
            total_sent += self.vbox.put_scancodes(codes)
            if count > 1:
                self._sleep_guard(0.05)
        return {"key": key, "count": count, "scancodes_sent": total_sent}

    def hotkey(self, keys: list[str]) -> dict[str, Any]:
        self.state_store.assert_can_act()
        codes = combo_to_scancodes(keys)
        sent = self.vbox.put_scancodes(codes)
        return {"keys": keys, "scancodes_sent": sent}
