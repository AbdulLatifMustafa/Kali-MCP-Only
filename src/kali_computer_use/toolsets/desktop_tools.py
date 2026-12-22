"""DesktopToolset: Visual, Screen, Mouse, Keyboard, Window & Media MCP tools (20 tools)."""

from __future__ import annotations

import base64
import time
from typing import Any, Literal

from mcp import types
from mcp.server.mcpserver import MCPServer

from ..core.base import BaseToolRegistrar, err_json, handle_tool_exception, ok_json
from ..core.helpers import clamp


class DesktopToolset(BaseToolRegistrar):
    """Handles visual inspection, GUI input, window management, and x11grab recording."""

    category = "desktop"

    @staticmethod
    def _parse_region(
        rx: int | None, ry: int | None, rw: int | None, rh: int | None
    ) -> tuple[int, int, int, int] | None:
        if any(v is not None for v in (rx, ry, rw, rh)):
            if any(v is None for v in (rx, ry, rw, rh)):
                raise ValueError("Specify all four region_x/y/w/h values or none.")
            return (int(rx), int(ry), int(rw), int(rh))  # type: ignore[arg-type]
        return None

    @staticmethod
    def _img_response(image_bytes: bytes, mime_type: str, info_json: str) -> list[types.ImageContent | types.TextContent]:
        return [
            types.ImageContent(
                type="image",
                data=base64.b64encode(image_bytes).decode("ascii"),
                mimeType=mime_type,
            ),
            types.TextContent(type="text", text=info_json),
        ]

    def register(self, server: MCPServer) -> None:
        mgr = self.mgr

        # --- Visual & Screen (8) ---

        @server.tool(
            name="kali_screenshot",
            description="Capture Kali VM desktop screenshot (optional region, png/jpeg, quality, max_width).",
        )
        def kali_screenshot(
            region_x: int | None = None,
            region_y: int | None = None,
            region_w: int | None = None,
            region_h: int | None = None,
            format: Literal["png", "jpeg"] | None = None,
            quality: int | None = None,
            max_width: int | None = None,
            screen_id: int = 0,
        ) -> list[types.ImageContent | types.TextContent]:
            try:
                region = self._parse_region(region_x, region_y, region_w, region_h)
                params = {"region": region, "format": format, "quality": quality, "max_width": max_width, "screen_id": screen_id}
                res, meta = mgr.execute_guarded(
                    "kali_screenshot", params,
                    lambda: mgr.screenshots.capture(region=region, fmt=format, quality=quality, max_width=max_width, screen_id=screen_id),
                )
                data = {
                    "original_width": res.original_width, "original_height": res.original_height,
                    "output_width": res.output_width, "output_height": res.output_height,
                    "region": res.region, "scale_x": res.scale_x, "scale_y": res.scale_y,
                    "format": res.fmt, "mime_type": res.mime_type, "change_ratio": res.change_ratio,
                    "capture_ms": res.capture_ms, "sha256": res.sha256,
                }
                return self._img_response(res.image_bytes, res.mime_type, ok_json(data, meta))
            except Exception as exc:
                return [types.TextContent(type="text", text=handle_tool_exception(exc))]

        @server.tool(
            name="kali_get_screen_info",
            description="Return Kali VM display resolution, monitor status, mouse capability, and session info.",
        )
        def kali_get_screen_info(screen_id: int = 0) -> str:
            return self.guarded_call("kali_get_screen_info", {"screen_id": screen_id}, lambda: mgr.vbox.get_screen_info(screen_id))

        @server.tool(
            name="kali_get_active_window",
            description="Return the currently focused Kali X11 window title, ID, PID, and process name.",
        )
        def kali_get_active_window() -> str:
            return self.guarded_call("kali_get_active_window", {}, mgr.windows.get_active_window)

        @server.tool(
            name="kali_list_windows",
            description="List open desktop windows in Kali Linux (requires GuestControl with wmctrl/xdotool).",
        )
        def kali_list_windows(include_untitled: bool = False) -> str:
            return self.guarded_call(
                "kali_list_windows", {"include_untitled": include_untitled},
                lambda: {"windows": (ws := mgr.windows.list_windows(include_untitled=include_untitled)), "count": len(ws)},
            )

        @server.tool(
            name="kali_wait_for_screen_change",
            description="Adaptive closed-loop wait: polls screenshots until change exceeds min_change_ratio or timeout.",
        )
        def kali_wait_for_screen_change(
            timeout_sec: float = 10.0,
            poll_interval_sec: float = 0.5,
            min_change_ratio: float = 0.005,
            format: Literal["png", "jpeg"] = "jpeg",
            max_width: int = 1280,
        ) -> list[types.ImageContent | types.TextContent]:
            timeout_sec = clamp(timeout_sec, 0.5, 60.0)
            poll_interval_sec = clamp(poll_interval_sec, 0.2, 5.0)
            min_change_ratio = clamp(min_change_ratio, 0.0001, 1.0)

            def _wait():
                t0 = time.monotonic()
                last = mgr.screenshots.capture(fmt=format, max_width=max_width)
                changed, polls = False, 1
                while (time.monotonic() - t0) < timeout_sec:
                    mgr.state.assert_can_act(require_unpaused=False)
                    time.sleep(min(poll_interval_sec, max(0.05, timeout_sec - (time.monotonic() - t0))))
                    last = mgr.screenshots.capture(fmt=format, max_width=max_width)
                    polls += 1
                    if last.change_ratio is not None and last.change_ratio >= min_change_ratio:
                        changed = True
                        break
                return last, changed, polls, round((time.monotonic() - t0) * 1000.0, 1)

            try:
                (res, changed, polls, waited_ms), meta = mgr.execute_guarded(
                    "kali_wait_for_screen_change",
                    {"timeout_sec": timeout_sec, "min_change_ratio": min_change_ratio}, _wait,
                )
                data = {
                    "changed": changed, "polls": polls, "waited_ms": waited_ms,
                    "change_ratio": res.change_ratio, "output_width": res.output_width,
                    "output_height": res.output_height, "format": res.fmt,
                }
                return self._img_response(res.image_bytes, res.mime_type, ok_json(data, meta))
            except Exception as exc:
                return [types.TextContent(type="text", text=handle_tool_exception(exc))]

        @server.tool(
            name="kali_visual_inspect",
            description="Combined visual snapshot: screenshot + active window + open windows + perceptual dHash64 + UI state.",
        )
        def kali_visual_inspect(
            format: Literal["png", "jpeg"] = "jpeg",
            max_width: int = 1280,
            quality: int = 80,
            task_id: str | None = None,
            evidence_label: str = "visual_inspect",
        ) -> list[types.ImageContent | types.TextContent]:
            try:
                (shot, analysis), meta = mgr.execute_guarded(
                    "kali_visual_inspect",
                    {"format": format, "max_width": max_width, "task_id": task_id},
                    lambda: mgr.visual.inspect(fmt=format, max_width=max_width, quality=quality),
                )
                if task_id:
                    ev = mgr.evidence.record_bytes(
                        task_id, kind="screenshot", label=evidence_label, data=shot.image_bytes,
                        ext=shot.fmt, note=f"ui_state={analysis.get('ui_state')}",
                        metadata={"active_window": analysis.get("active_window")},
                    )
                    analysis["evidence_ref"] = ev["relative_path"]
                    mgr.planner.update_session_context(
                        task_id, active_window=analysis.get("active_window"),
                        open_windows=analysis.get("open_windows"), last_screenshot_sha256=shot.sha256,
                    )
                return self._img_response(shot.image_bytes, shot.mime_type, ok_json(analysis, meta))
            except Exception as exc:
                return [types.TextContent(type="text", text=handle_tool_exception(exc))]

        @server.tool(
            name="kali_verify_action",
            description="Closed-loop visual & window verification against baseline frame and expected active window.",
        )
        def kali_verify_action(
            expected_active_window: str | None = None,
            min_change_ratio: float = 0.002,
            region_x: int | None = None,
            region_y: int | None = None,
            region_w: int | None = None,
            region_h: int | None = None,
            settle_timeout_sec: float = 3.0,
            task_id: str | None = None,
            evidence_label: str = "verify",
        ) -> list[types.ImageContent | types.TextContent]:
            try:
                region = self._parse_region(region_x, region_y, region_w, region_h)
            except ValueError as exc:
                return [types.TextContent(type="text", text=err_json("INVALID_INPUT", str(exc)))]
            try:
                (shot, verdict), meta = mgr.execute_guarded(
                    "kali_verify_action",
                    {"expected_active_window": expected_active_window, "min_change_ratio": min_change_ratio, "region": region, "task_id": task_id},
                    lambda: mgr.visual.verify_action_effect(
                        expected_active_window=expected_active_window, min_change_ratio=min_change_ratio,
                        region=region, settle_timeout_sec=settle_timeout_sec,
                    ),
                )
                if task_id:
                    ev = mgr.evidence.record_bytes(
                        task_id, kind="screenshot", label=evidence_label, data=shot.image_bytes,
                        ext=shot.fmt, note=f"verified={verdict['verified']} diagnosis={verdict['diagnosis']}",
                    )
                    verdict["evidence_ref"] = ev["relative_path"]
                return self._img_response(shot.image_bytes, shot.mime_type, ok_json(verdict, meta))
            except Exception as exc:
                return [types.TextContent(type="text", text=handle_tool_exception(exc))]

        @server.tool(
            name="kali_record_screen",
            description="Start, stop, or inspect an FFmpeg x11grab MP4 screen recording of the Kali desktop.",
        )
        def kali_record_screen(
            action: Literal["start", "stop", "status"] = "status",
            output_path: str | None = None,
            framerate: int = 25,
            crf: int = 22,
            draw_mouse: bool = True,
            display: str | None = None,
            approval_id: str | None = None,
        ) -> str:
            return self.guarded_call(
                "kali_record_screen",
                {"action": action, "output_path": output_path, "framerate": framerate},
                lambda: mgr.ops.record_screen(action=action, output_path=output_path, framerate=framerate, crf=crf, draw_mouse=draw_mouse, display=display),
                approval_id=approval_id,
                auth_params={"action": action, "output_path": output_path, "framerate": framerate, "crf": crf, "draw_mouse": draw_mouse, "display": display},
            )

        # --- Mouse (5) ---

        @server.tool(name="kali_mouse_move", description="Move virtual Kali mouse cursor to absolute X/Y coordinates.")
        def kali_mouse_move(x: int, y: int) -> str:
            return self.guarded_call("kali_mouse_move", {"x": x, "y": y}, lambda: mgr.inputs.move_mouse(x, y), is_input_action=True)

        @server.tool(name="kali_mouse_click", description="Click inside Kali VM at X/Y ('left', 'right', or 'middle').")
        def kali_mouse_click(x: int, y: int, button: Literal["left", "right", "middle"] = "left", clicks: int = 1, approval_id: str | None = None) -> str:
            return self.guarded_call(
                "kali_mouse_click", {"x": x, "y": y, "button": button, "clicks": clicks},
                lambda: mgr.inputs.click(x, y, button=button, clicks=clicks),
                approval_id=approval_id, is_input_action=True,
            )

        @server.tool(name="kali_mouse_double_click", description="Double-click inside Kali VM at absolute X/Y coordinates.")
        def kali_mouse_double_click(x: int, y: int, button: Literal["left", "right", "middle"] = "left", approval_id: str | None = None) -> str:
            return self.guarded_call(
                "kali_mouse_double_click", {"x": x, "y": y, "button": button},
                lambda: mgr.inputs.click(x, y, button=button, clicks=2),
                approval_id=approval_id, is_input_action=True,
            )

        @server.tool(name="kali_mouse_scroll", description="Scroll mouse wheel inside Kali (negative dy scrolls down).")
        def kali_mouse_scroll(dy: int = 0, dx: int = 0, x: int | None = None, y: int | None = None) -> str:
            return self.guarded_call(
                "kali_mouse_scroll", {"dy": dy, "dx": dx, "x": x, "y": y},
                lambda: mgr.inputs.scroll(dy=dy, dx=dx, x=x, y=y), is_input_action=True,
            )

        @server.tool(name="kali_mouse_drag", description="Click-and-drag inside Kali VM from start_x/y to end_x/y.")
        def kali_mouse_drag(
            start_x: int, start_y: int, end_x: int, end_y: int,
            button: Literal["left", "right", "middle"] = "left", steps: int = 12,
            approval_id: str | None = None,
        ) -> str:
            return self.guarded_call(
                "kali_mouse_drag", {"start_x": start_x, "start_y": start_y, "end_x": end_x, "end_y": end_y, "button": button, "steps": steps},
                lambda: mgr.inputs.drag(start_x, start_y, end_x, end_y, button=button, steps=steps),
                approval_id=approval_id, is_input_action=True,
            )

        # --- Keyboard (3) ---

        @server.tool(name="kali_type_text", description="Type arbitrary ASCII or Unicode text into the focused Kali window (Level 4 for terminal/unknown).")
        def kali_type_text(text: str, press_enter: bool = False, approval_id: str | None = None) -> str:
            return self.guarded_call(
                "kali_type_text", {"text_len": len(text), "press_enter": press_enter},
                lambda: mgr.inputs.type_text(text, press_enter=press_enter),
                approval_id=approval_id, is_input_action=True,
                auth_params={"text": text, "press_enter": press_enter},
            )

        @server.tool(name="kali_press_key", description="Press a single key (e.g. 'enter', 'esc') or chord (e.g. 'ctrl+c') (Level 4 for terminal/unknown).")
        def kali_press_key(key: str, count: int = 1, approval_id: str | None = None) -> str:
            return self.guarded_call(
                "kali_press_key", {"key": key, "count": count},
                lambda: mgr.inputs.press_key(key, count=count),
                approval_id=approval_id, is_input_action=True,
            )

        @server.tool(name="kali_hotkey", description="Execute a keyboard shortcut chord inside Kali (e.g. ['ctrl','alt','t']) (Level 4 for terminal/unknown).")
        def kali_hotkey(keys: list[str], approval_id: str | None = None) -> str:
            return self.guarded_call(
                "kali_hotkey", {"keys": keys},
                lambda: mgr.inputs.hotkey(keys),
                approval_id=approval_id, is_input_action=True,
            )

        # --- Window Management (3) ---

        @server.tool(name="kali_open_application", description="Launch an installed desktop application inside Kali.")
        def kali_open_application(application: str, args: list[str] | None = None, approval_id: str | None = None) -> str:
            return self.guarded_call(
                "kali_open_application", {"application": application, "args": args or []},
                lambda: mgr.windows.open_application(application, args), approval_id=approval_id, is_input_action=True,
            )

        @server.tool(name="kali_focus_window", description="Focus/activate a Kali desktop window by title substring or ID.")
        def kali_focus_window(window_identifier: str) -> str:
            return self.guarded_call(
                "kali_focus_window", {"window_identifier": window_identifier},
                lambda: mgr.windows.focus_window(window_identifier), is_input_action=True,
            )

        @server.tool(name="kali_close_window", description="Close a Kali desktop window gracefully (or force=True).")
        def kali_close_window(window_identifier: str, force: bool = False) -> str:
            return self.guarded_call(
                "kali_close_window", {"window_identifier": window_identifier, "force": force},
                lambda: mgr.windows.close_window(window_identifier, force=force), is_input_action=True,
            )
