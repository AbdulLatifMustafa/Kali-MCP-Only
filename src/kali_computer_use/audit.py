"""Structured JSONL audit logger with rotation and mandatory secret redaction."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import redact_secrets
from .security.redactor import deep_redact


class AuditLogger:
    """Thread-safe rotating JSONL audit log that persists independently of the VM."""

    def __init__(
        self,
        log_file: Path,
        max_bytes: int = 5_242_880,
        backup_count: int = 5,
    ) -> None:
        self.log_file = Path(log_file)
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self._lock = threading.RLock()
        self.log_file.parent.mkdir(parents=True, exist_ok=True)

    def _rotate_if_needed(self) -> None:
        if not self.log_file.is_file():
            return
        if self.log_file.stat().st_size < self.max_bytes:
            return
        for idx in range(self.backup_count - 1, 0, -1):
            src = self.log_file.with_suffix(f".jsonl.{idx}")
            dst = self.log_file.with_suffix(f".jsonl.{idx + 1}")
            if src.is_file():
                os.replace(src, dst)
        first_backup = self.log_file.with_suffix(".jsonl.1")
        os.replace(self.log_file, first_backup)

    def log(
        self,
        *,
        tool_name: str,
        target_vm: str,
        permission_level: int,
        approval_status: str,
        result: str,
        duration_ms: float = 0.0,
        parameters: dict[str, Any] | None = None,
        response_preview: str | None = None,
        error: str | None = None,
        event_type: str = "tool_call",
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "tool_name": tool_name,
            "target_vm": target_vm,
            "permission_level": permission_level,
            "approval_status": approval_status,
            "parameters": deep_redact(redact_secrets(parameters or {})),
            "result": result,
            "duration_ms": round(duration_ms, 2),
            "response_preview": deep_redact(redact_secrets(response_preview)) if response_preview else None,
            "error": deep_redact(redact_secrets(error)) if error else None,
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            self._rotate_if_needed()
            with open(self.log_file, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
        return entry

    def get_recent(self, limit: int = 50, tool_filter: str | None = None) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 500))
        entries: list[dict[str, Any]] = []
        with self._lock:
            files = [self.log_file]
            for idx in range(1, self.backup_count + 1):
                backup = self.log_file.with_suffix(f".jsonl.{idx}")
                if backup.is_file():
                    files.append(backup)
            for path in files:
                if not path.is_file():
                    continue
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                for raw_line in reversed(lines):
                    if not raw_line.strip():
                        continue
                    try:
                        rec = json.loads(raw_line)
                    except json.JSONDecodeError:
                        continue
                    if tool_filter and rec.get("tool_name") != tool_filter:
                        continue
                    entries.append(rec)
                    if len(entries) >= limit:
                        return entries
        return entries
