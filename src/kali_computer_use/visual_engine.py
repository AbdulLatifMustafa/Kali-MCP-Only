"""Visual Reasoning & Closed-Loop Verification Engine (fast, zero external OCR deps)."""

from __future__ import annotations

import io
import time
from typing import Any, Literal

from PIL import Image, ImageChops, ImageStat

from .screenshot_engine import ScreenshotEngine, ScreenshotResult
from .window_manager import WindowManager


def compute_dhash(img: Image.Image, hash_size: int = 8) -> str:
    """Compute a 64-bit difference perceptual hash for fast duplicate-screen detection."""
    small = img.convert("L").resize((hash_size + 1, hash_size), Image.Resampling.BILINEAR)
    pixels = list(small.get_flattened_data() if hasattr(small, "get_flattened_data") else small.getdata())
    bits = 0
    for row in range(hash_size):
        row_start = row * (hash_size + 1)
        for col in range(hash_size):
            bits = (bits << 1) | (1 if pixels[row_start + col] > pixels[row_start + col + 1] else 0)
    return f"{bits:016x}"


def hamming_distance_hex(h1: str, h2: str) -> int:
    try:
        return (int(h1, 16) ^ int(h2, 16)).bit_count()
    except ValueError:
        return 64


def compute_region_diff(
    prev_img: Image.Image,
    curr_img: Image.Image,
    region: tuple[int, int, int, int] | None = None,
) -> float:
    """Compute normalized mean absolute difference [0.0, 1.0] full-frame or inside ROI."""
    if region is not None:
        rx, ry, rw, rh = region
        w, h = curr_img.size
        box = (max(0, rx), max(0, ry), min(w, rx + max(1, rw)), min(h, ry + max(1, rh)))
        a = prev_img.convert("RGB").crop(box)
        b = curr_img.convert("RGB").crop(box)
    else:
        a = prev_img.convert("RGB").resize((160, 90), Image.Resampling.BILINEAR)
        b = curr_img.convert("RGB").resize((160, 90), Image.Resampling.BILINEAR)
    if a.size != b.size:
        a = a.resize(b.size, Image.Resampling.BILINEAR)
    diff = ImageChops.difference(a, b)
    stat = ImageStat.Stat(diff)
    return round(sum(stat.mean) / (3.0 * 255.0), 5)


class VisualEngine:
    """Captures structured desktop state and verifies whether GUI actions succeeded."""

    def __init__(self, screenshots: ScreenshotEngine, windows: WindowManager) -> None:
        self.screenshots = screenshots
        self.windows = windows
        self._baseline_image: Image.Image | None = None
        self._baseline_dhash: str = ""
        self._baseline_sha256: str = ""
        self._baseline_active_title: str = ""

    def inspect(
        self,
        *,
        fmt: Literal["png", "jpeg"] = "jpeg",
        max_width: int = 1280,
        quality: int = 80,
        include_windows: bool = True,
        update_baseline: bool = True,
    ) -> tuple[ScreenshotResult, dict[str, Any]]:
        """Capture one screenshot plus active/open window metadata & perceptual metrics."""
        t0 = time.perf_counter()
        shot = self.screenshots.capture(fmt=fmt, max_width=max_width, quality=quality)
        img = Image.open(io.BytesIO(shot.image_bytes))
        img.load()

        gray = img.convert("L")
        stat = ImageStat.Stat(gray)
        mean_luma = round(float(stat.mean[0]), 2)
        stddev_luma = round(float(stat.stddev[0]), 2)
        dhash = compute_dhash(img)

        dhash_dist: int | None = None
        diff_from_baseline: float | None = None
        if self._baseline_image is not None and self._baseline_dhash:
            dhash_dist = hamming_distance_hex(self._baseline_dhash, dhash)
            diff_from_baseline = compute_region_diff(self._baseline_image, img)

        active_win: dict[str, Any] = {}
        open_wins: list[dict[str, Any]] = []
        window_error: str | None = None
        if include_windows and self.windows.guest.is_configured():
            try:
                active_win = self.windows.get_active_window()
            except Exception as exc:
                window_error = str(exc)
            try:
                open_wins = self.windows.list_windows(include_untitled=False)
            except Exception as exc:
                window_error = window_error or str(exc)

        # Infer coarse UI state from brightness/variance & window titles
        title_l = str(active_win.get("title") or "").lower()
        if mean_luma < 4.0 and stddev_luma < 2.0:
            ui_state = "blank_or_black"
        elif "screensaver" in title_l or "lock" in title_l:
            ui_state = "locked"
        elif title_l in ("desktop", ""):
            ui_state = "desktop"
        else:
            ui_state = "application_active"

        if update_baseline:
            self._baseline_image = img.copy()
            self._baseline_dhash = dhash
            self._baseline_sha256 = shot.sha256
            self._baseline_active_title = str(active_win.get("title") or "")

        analysis: dict[str, Any] = {
            "ui_state": ui_state,
            "active_window": active_win,
            "open_windows_count": len(open_wins),
            "open_windows": open_wins[:25],
            "window_error": window_error,
            "image": {
                "original_width": shot.original_width,
                "original_height": shot.original_height,
                "output_width": shot.output_width,
                "output_height": shot.output_height,
                "scale_x": shot.scale_x,
                "scale_y": shot.scale_y,
                "format": shot.fmt,
                "sha256": shot.sha256,
                "dhash64": dhash,
                "mean_brightness": mean_luma,
                "contrast_stddev": stddev_luma,
                "change_ratio": shot.change_ratio,
                "change_from_baseline": diff_from_baseline,
                "dhash_distance_from_baseline": dhash_dist,
                "capture_ms": shot.capture_ms,
            },
            "inspect_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        return shot, analysis

    def verify_action_effect(
        self,
        *,
        expected_active_window: str | None = None,
        min_change_ratio: float = 0.002,
        region: tuple[int, int, int, int] | None = None,
        settle_timeout_sec: float = 3.0,
        poll_interval_sec: float = 0.4,
        fmt: Literal["png", "jpeg"] = "jpeg",
        max_width: int = 1280,
    ) -> tuple[ScreenshotResult, dict[str, Any]]:
        """Closed-loop verification against previous baseline screenshot and/or expected window."""
        t0 = time.monotonic()
        baseline = self._baseline_image
        verified = False
        active_matched: bool | None = None
        last_change: float = 0.0
        polls = 0
        shot: ScreenshotResult | None = None
        analysis: dict[str, Any] = {}

        while True:
            polls += 1
            shot, analysis = self.inspect(
                fmt=fmt,
                max_width=max_width,
                include_windows=True,
                update_baseline=False,
            )
            curr_img = Image.open(io.BytesIO(shot.image_bytes))
            curr_img.load()

            if baseline is not None:
                # Scale ROI if image was downscaled
                scaled_roi = None
                if region is not None:
                    sx = shot.scale_x or 1.0
                    sy = shot.scale_y or 1.0
                    scaled_roi = (
                        int(round(region[0] / sx)),
                        int(round(region[1] / sy)),
                        int(round(region[2] / sx)),
                        int(round(region[3] / sy)),
                    )
                last_change = compute_region_diff(baseline, curr_img, scaled_roi)
            else:
                last_change = float(shot.change_ratio or 0.0)

            changed = last_change >= min_change_ratio

            if expected_active_window:
                cur_title = str(analysis.get("active_window", {}).get("title") or "")
                cur_proc = str(analysis.get("active_window", {}).get("process") or "")
                needle = expected_active_window.lower()
                active_matched = (needle in cur_title.lower()) or (needle in cur_proc.lower())
                verified = bool(active_matched) and (changed or baseline is None)
            else:
                verified = changed

            if verified or (time.monotonic() - t0) >= settle_timeout_sec:
                # Advance baseline to latest verified frame
                self._baseline_image = curr_img.copy()
                self._baseline_dhash = analysis["image"]["dhash64"]
                self._baseline_sha256 = shot.sha256
                self._baseline_active_title = str(analysis.get("active_window", {}).get("title") or "")
                break

            remaining = settle_timeout_sec - (time.monotonic() - t0)
            time.sleep(min(poll_interval_sec, max(0.05, remaining)))

        if verified:
            diagnosis = "verified"
        elif expected_active_window and active_matched is False:
            diagnosis = "unexpected_window"
        elif analysis.get("ui_state") == "blank_or_black":
            diagnosis = "blank_screen"
        elif analysis.get("ui_state") == "locked":
            diagnosis = "screen_locked"
        else:
            diagnosis = "no_visual_change"

        result = {
            "verified": verified,
            "diagnosis": diagnosis,
            "changed": last_change >= min_change_ratio,
            "change_ratio": last_change,
            "min_change_ratio": min_change_ratio,
            "expected_active_window": expected_active_window,
            "active_window_matched": active_matched,
            "active_window": analysis.get("active_window"),
            "ui_state": analysis.get("ui_state"),
            "polls": polls,
            "waited_ms": round((time.monotonic() - t0) * 1000.0, 1),
            "image": analysis.get("image"),
        }
        assert shot is not None
        return shot, result
