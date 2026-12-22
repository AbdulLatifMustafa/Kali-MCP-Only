"""Immutable task-scoped Evidence Manager with SHA-256 integrity manifests."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import redact_secrets

_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_name(value: str, default: str = "item") -> str:
    cleaned = _SAFE_ID_RE.sub("_", value.strip()).strip("._-")
    return cleaned[:64] or default


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EvidenceManager:
    """Stores write-once screenshots, outputs, logs, errors, and summaries per task."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def task_dir(self, task_id: str) -> Path:
        safe = _safe_name(task_id, "task")
        root = self.base_dir / safe
        for sub in ("screenshots", "outputs", "logs", "errors"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        return root

    def _next_filename(self, directory: Path, label: str, ext: str) -> Path:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_label = _safe_name(label, "artifact")
        seq = 1
        while True:
            candidate = directory / f"{ts}_{seq:03d}_{safe_label}.{ext.lstrip('.')}"
            if not candidate.exists():
                return candidate
            seq += 1

    def _append_manifest(self, root: Path, record: dict[str, Any]) -> dict[str, Any]:
        manifest = root / "manifest.jsonl"
        with open(manifest, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            fh.flush()
        return record

    def _append_event(self, root: Path, event: dict[str, Any]) -> None:
        log_path = root / "logs" / "task_events.jsonl"
        safe_ev = redact_secrets(event)
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(safe_ev, ensure_ascii=False) + "\n")
            fh.flush()

    def record_bytes(
        self,
        task_id: str,
        *,
        kind: str,  # screenshot | output | error
        label: str,
        data: bytes,
        ext: str,
        note: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        sub_map = {"screenshot": "screenshots", "output": "outputs", "error": "errors"}
        subdir_name = sub_map.get(kind, "outputs")
        with self._lock:
            root = self.task_dir(task_id)
            target = self._next_filename(root / subdir_name, label, ext)
            # Write-once guarantee: open with exclusive creation 'xb'
            with open(target, "xb") as fh:
                fh.write(data)
            digest = _sha256_bytes(data)
            rel = target.relative_to(root).as_posix()
            rec: dict[str, Any] = {
                "timestamp": _utc_now(),
                "task_id": task_id,
                "kind": kind,
                "label": label,
                "relative_path": rel,
                "size_bytes": len(data),
                "sha256": digest,
                "note": redact_secrets(note),
                "metadata": redact_secrets(metadata or {}),
            }
            self._append_manifest(root, rec)
            self._append_event(root, {"timestamp": rec["timestamp"], "event": "evidence_recorded", "kind": kind, "relative_path": rel, "sha256": digest})
            return rec

    def record_text(
        self,
        task_id: str,
        *,
        kind: str = "output",
        label: str,
        text: str,
        ext: str = "txt",
        note: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        scrubbed = redact_secrets(text)
        raw = str(scrubbed).encode("utf-8")
        return self.record_bytes(
            task_id,
            kind=kind,
            label=label,
            data=raw,
            ext=ext,
            note=note,
            metadata=metadata,
        )

    def record_json(
        self,
        task_id: str,
        *,
        kind: str = "output",
        label: str,
        payload: dict[str, Any],
        note: str = "",
    ) -> dict[str, Any]:
        scrubbed = redact_secrets(payload)
        raw = json.dumps(scrubbed, ensure_ascii=False, indent=2).encode("utf-8")
        return self.record_bytes(task_id, kind=kind, label=label, data=raw, ext="json", note=note)

    def log_event(self, task_id: str, event_type: str, details: dict[str, Any] | None = None) -> None:
        with self._lock:
            root = self.task_dir(task_id)
            self._append_event(
                root,
                {"timestamp": _utc_now(), "event": event_type, "details": redact_secrets(details or {})},
            )

    def read_manifest(self, task_id: str) -> list[dict[str, Any]]:
        root = self.task_dir(task_id)
        manifest = root / "manifest.jsonl"
        if not manifest.is_file():
            return []
        items: list[dict[str, Any]] = []
        for line in manifest.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return items

    def verify_integrity(self, task_id: str) -> dict[str, Any]:
        """Recompute SHA-256 for every artifact in the task manifest."""
        root = self.task_dir(task_id)
        entries = self.read_manifest(task_id)
        verified = 0
        mismatched: list[str] = []
        missing: list[str] = []
        for rec in entries:
            rel = str(rec.get("relative_path", ""))
            expected = str(rec.get("sha256", ""))
            path = root / rel
            if not path.is_file():
                missing.append(rel)
                continue
            actual = _sha256_bytes(path.read_bytes())
            if actual == expected:
                verified += 1
            else:
                mismatched.append(rel)
        return {
            "task_id": task_id,
            "evidence_dir": str(root),
            "total_artifacts": len(entries),
            "verified": verified,
            "missing": missing,
            "mismatched": mismatched,
            "integrity_ok": (not missing and not mismatched),
        }

    def generate_summary(self, task_id: str, task_data: dict[str, Any] | None = None) -> dict[str, Any]:
        """Write a verifiable Markdown summary report (never mutates original evidence files)."""
        root = self.task_dir(task_id)
        integrity = self.verify_integrity(task_id)
        entries = self.read_manifest(task_id)

        lines: list[str] = [
            f"# Evidence Summary — {task_id}",
            "",
            f"- **Generated (UTC):** `{_utc_now()}`",
            f"- **Directory:** `{root}`",
            f"- **Artifacts:** `{integrity['total_artifacts']}` (`verified={integrity['verified']}`, `missing={len(integrity['missing'])}`, `mismatched={len(integrity['mismatched'])}`)",
            f"- **Integrity Verified:** `{integrity['integrity_ok']}`",
            "",
        ]
        if task_data:
            lines.extend(
                [
                    "## Task Overview",
                    "",
                    f"- **Objective:** {task_data.get('objective', '')}",
                    f"- **Status:** `{task_data.get('status', 'unknown')}`",
                    f"- **Steps:**",
                    "",
                    "| # | Step | Status | Expected | Actual |",
                    "| :-: | :--- | :---: | :--- | :--- |",
                ]
            )
            for idx, step in enumerate(task_data.get("steps", []), start=1):
                lines.append(
                    f"| {idx} | {step.get('title', '')} | `{step.get('status', '')}` | "
                    f"{step.get('expected_result', '')} | {step.get('actual_result', '')} |"
                )
            lines.append("")

        lines.extend(
            [
                "## Evidence Manifest (SHA-256)",
                "",
                "| Timestamp | Kind | Path | Bytes | SHA-256 |",
                "| :--- | :---: | :--- | ---: | :--- |",
            ]
        )
        for rec in entries:
            lines.append(
                f"| `{rec.get('timestamp', '')}` | `{rec.get('kind', '')}` | `{rec.get('relative_path', '')}` | "
                f"{rec.get('size_bytes', 0)} | `{rec.get('sha256', '')[:16]}...` |"
            )
        lines.append("")

        summary_path = root / "summary.md"
        summary_path.write_text("\n".join(lines), encoding="utf-8")
        return {
            "summary_path": str(summary_path),
            "integrity": integrity,
        }
