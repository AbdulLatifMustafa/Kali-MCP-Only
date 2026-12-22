"""Screenshot capture, region cropping, quality/resolution scaling, and change detection."""

from __future__ import annotations

import hashlib
import io
import logging
import time
from dataclasses import dataclass
from typing import Literal

from PIL import Image, ImageChops, ImageStat

from .config import AppConfig
from .vbox_adapter import VirtualBoxAdapter


@dataclass(frozen=True)
class ScreenshotResult:
    image_bytes: bytes
    mime_type: str
    fmt: str
    original_width: int
    original_height: int
    output_width: int
    output_height: int
    region: tuple[int, int, int, int] | None
    scale_x: float
    scale_y: float
    sha256: str
    change_ratio: float | None
    capture_ms: float


def compute_change_ratio(prev_img: Image.Image, curr_img: Image.Image) -> float:
    """Compute normalized mean absolute pixel difference [0.0, 1.0] on small thumbnails."""
    a = prev_img.convert("RGB").resize((160, 90), Image.Resampling.BILINEAR)
    b = curr_img.convert("RGB").resize((160, 90), Image.Resampling.BILINEAR)
    diff = ImageChops.difference(a, b)
    stat = ImageStat.Stat(diff)
    return round(sum(stat.mean) / (3.0 * 255.0), 5)


class ScreenshotEngine:
    """Captures VM screenshots efficiently and tracks visual change for closed-loop control."""

    def __init__(self, config: AppConfig, vbox: VirtualBoxAdapter) -> None:
        self.config = config
        self.vbox = vbox
        self._last_image: Image.Image | None = None
        self._last_sha256: str = ""

    def capture(
        self,
        *,
        region: tuple[int, int, int, int] | None = None,
        fmt: Literal["png", "jpeg"] | None = None,
        quality: int | None = None,
        max_width: int | None = None,
        screen_id: int = 0,
        save_latest: bool = True,
    ) -> ScreenshotResult:
        t0 = time.perf_counter()
        raw_png, orig_w, orig_h = self.vbox.take_screenshot_png(screen_id=screen_id)
        img = Image.open(io.BytesIO(raw_png))
        img.load()

        # Persist raw full frame for dashboard viewing
        if save_latest:
            try:
                tmp = self.config.last_screenshot_file.with_suffix(".tmp.png")
                tmp.write_bytes(raw_png)
                tmp.replace(self.config.last_screenshot_file)
            except OSError as exc:
                logging.getLogger(__name__).debug("Failed to persist latest screenshot: %s", exc)

        applied_region: tuple[int, int, int, int] | None = None
        if region is not None:
            rx, ry, rw, rh = region
            if rw <= 0 or rh <= 0:
                raise ValueError("Region width and height must be positive integers")
            x1 = max(0, min(rx, orig_w - 1))
            y1 = max(0, min(ry, orig_h - 1))
            x2 = max(x1 + 1, min(rx + rw, orig_w))
            y2 = max(y1 + 1, min(ry + rh, orig_h))
            img = img.crop((x1, y1, x2, y2))
            applied_region = (x1, y1, x2 - x1, y2 - y1)

        change_ratio: float | None = None
        if region is None and self._last_image is not None:
            change_ratio = compute_change_ratio(self._last_image, img)
        if region is None:
            self._last_image = img.copy()

        target_max_w = max_width or self.config.screenshot_max_width
        out_w, out_h = img.size
        scale_x = 1.0
        scale_y = 1.0
        if target_max_w and out_w > target_max_w:
            ratio = target_max_w / float(out_w)
            new_w = max(1, int(round(out_w * ratio)))
            new_h = max(1, int(round(out_h * ratio)))
            img = img.resize((new_w, new_h), Image.Resampling.LANCZOS)
            scale_x = out_w / float(new_w)
            scale_y = out_h / float(new_h)
            out_w, out_h = new_w, new_h

        out_fmt = (fmt or self.config.screenshot_format).lower()
        out_quality = int(quality or self.config.screenshot_quality)
        buf = io.BytesIO()
        if out_fmt == "jpeg":
            img.convert("RGB").save(buf, format="JPEG", quality=out_quality, optimize=True)
            mime_type = "image/jpeg"
        else:
            img.save(buf, format="PNG", optimize=True)
            mime_type = "image/png"
            out_fmt = "png"

        payload = buf.getvalue()
        digest = hashlib.sha256(payload).hexdigest()
        if region is None:
            self._last_sha256 = digest

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return ScreenshotResult(
            image_bytes=payload,
            mime_type=mime_type,
            fmt=out_fmt,
            original_width=orig_w,
            original_height=orig_h,
            output_width=out_w,
            output_height=out_h,
            region=applied_region,
            scale_x=round(scale_x, 4),
            scale_y=round(scale_y, 4),
            sha256=digest,
            change_ratio=change_ratio,
            capture_ms=round(elapsed_ms, 2),
        )
