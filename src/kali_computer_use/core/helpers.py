"""Lightweight shared utilities, smart caching & resource cleanup helpers."""

from __future__ import annotations

import functools
import hashlib
import json
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlparse

T = TypeVar("T")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json(obj: Any) -> bytes:
    """Deterministic compact UTF-8 JSON for hashing and Ed25519/HMAC signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8", errors="replace"))


def sha256_file(path: Path, max_bytes: int = 100 * 1024 * 1024) -> str | None:
    if not path.is_file() or path.stat().st_size > max_bytes:
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def clamp(value: float, lo: float, hi: float) -> float:
    return max(lo, min(float(value), hi))


def single_line(text: str, limit: int = 240) -> str:
    s = text.replace("\r", "").replace("\n", " | ").strip()
    return (s[: limit - 3] + "...") if len(s) > limit else s


def parse_target_url(raw: str) -> dict[str, Any]:
    """Normalize any URL or host[:port] into {scheme, host, port, path, base_url}."""
    s = raw.strip()
    parsed = urlparse(s if "://" in s else f"http://{s}")
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    base_url = f"{scheme}://{host}:{port}" if host else ""
    return {"scheme": scheme, "host": host, "port": int(port), "path": path, "base_url": base_url}


def safe_unlink(*paths: str | Path) -> int:
    """Best-effort cleanup helper removing files if present; returns count deleted."""
    removed = 0
    for p in paths:
        try:
            fp = Path(p)
            if fp.is_file():
                fp.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def cleanup_stale_files(directory: str | Path, max_age_hours: float = 24.0, pattern: str = "*") -> dict[str, Any]:
    """Remove temporary/stale files older than max_age_hours under a directory."""
    d = Path(directory)
    if not d.is_dir():
        return {"directory": str(d), "removed": 0, "freed_bytes": 0}
    cutoff = time.time() - max(0.0, max_age_hours) * 3600.0
    removed = 0
    freed = 0
    for p in d.glob(pattern):
        if not p.is_file():
            continue
        try:
            st = p.stat()
            if st.st_mtime < cutoff:
                size = st.st_size
                p.unlink()
                removed += 1
                freed += size
        except OSError:
            continue
    return {"directory": str(d), "removed": removed, "freed_bytes": freed}


def ttl_lru_memo(maxsize: int = 64, ttl_sec: float = 30.0) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """Thread-safe smart memoization decorator with both LRU eviction and TTL expiration."""
    def decorator(fn: Callable[..., T]) -> Callable[..., T]:
        cache: OrderedDict[tuple[Any, ...], tuple[float, T]] = OrderedDict()
        lock = threading.Lock()

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            if kwargs.pop("_bypass_cache", False):
                res = fn(*args, **kwargs)
                return res
            key = (args, tuple(sorted(kwargs.items())))
            now = time.monotonic()
            with lock:
                hit = cache.get(key)
                if hit is not None and (now - hit[0]) < ttl_sec:
                    cache.move_to_end(key)
                    return hit[1]
            val = fn(*args, **kwargs)
            with lock:
                cache[key] = (now, val)
                cache.move_to_end(key)
                while len(cache) > maxsize:
                    cache.popitem(last=False)
            return val

        def cache_clear() -> None:
            with lock:
                cache.clear()

        wrapper.cache_clear = cache_clear  # type: ignore[attr-defined]
        return wrapper

    return decorator
