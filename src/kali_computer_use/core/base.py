"""Base inheritance abstractions eliminating boilerplate across toolsets, parsers & DB."""

from __future__ import annotations

import json
import sqlite3
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp.server.mcpserver import MCPServer

from ..permissions import PermissionDeniedError
from ..state import AutomationPausedError, EmergencyStopActiveError


def ok_json(data: dict[str, Any], meta: dict[str, Any]) -> str:
    return json.dumps({"ok": True, "data": data, "meta": meta}, ensure_ascii=False)


def err_json(code: str, message: str, extra: dict[str, Any] | None = None) -> str:
    payload: dict[str, Any] = {"ok": False, "error": {"code": code, "message": message}}
    if extra:
        payload["error"].update(extra)
    return json.dumps(payload, ensure_ascii=False)


def handle_tool_exception(exc: Exception) -> str:
    if isinstance(exc, PermissionDeniedError):
        return err_json(
            "PERMISSION_DENIED",
            str(exc),
            {
                "required_level": exc.decision.required_level,
                "current_level": exc.decision.current_level,
                "approval_status": exc.decision.approval_status,
                "approval_id": exc.decision.approval_id,
            },
        )
    if isinstance(exc, EmergencyStopActiveError):
        return err_json("EMERGENCY_STOP_ACTIVE", str(exc))
    if isinstance(exc, AutomationPausedError):
        return err_json("AUTOMATION_PAUSED", str(exc))
    if isinstance(exc, ValueError):
        return err_json("INVALID_INPUT", str(exc))
    return err_json(type(exc).__name__.upper(), str(exc))


class BaseToolRegistrar(ABC):
    """Abstract base class inherited by every modular MCP toolset.

    Centralizes guarded execution, error mapping, and JSON response formatting
    so individual tool definitions stay concise and uniform.
    """

    category: str = "general"

    def __init__(self, mgr: Any) -> None:
        self.mgr = mgr

    def guarded_call(
        self,
        tool_name: str,
        params: dict[str, Any],
        fn: Callable[[], Any],
        *,
        approval_id: str | None = None,
        requires_unpaused: bool = False,
        is_input_action: bool = False,
        auth_params: dict[str, Any] | None = None,
    ) -> str:
        """Run fn under SessionManager guards and return a standardized JSON envelope."""
        try:
            res, meta = self.mgr.execute_guarded(
                tool_name,
                params,
                fn,
                approval_id=approval_id,
                requires_unpaused=requires_unpaused,
                is_input_action=is_input_action,
                auth_params=auth_params,
            )
            return ok_json(res, meta)
        except Exception as exc:
            return handle_tool_exception(exc)

    @abstractmethod
    def register(self, server: MCPServer) -> None:
        """Register this toolset's MCP tools on the provided MCPServer."""


class BaseParser(ABC):
    """Abstract base class for structured security tool output parsers."""

    tool_name: str = "unknown"

    @abstractmethod
    def _parse(self, raw: str) -> dict[str, Any]:
        """Parse non-empty raw CLI output into normalized structured JSON."""

    def empty_result(self) -> dict[str, Any]:
        return {"tool": self.tool_name, "empty": True}

    def parse(self, raw: str) -> dict[str, Any]:
        if not raw or not raw.strip():
            return self.empty_result()
        return self._parse(raw.strip())

    def safe_parse(self, raw: str) -> dict[str, Any]:
        """Fault-tolerant parse returning empty_result + parse_error on malformed input."""
        try:
            return self.parse(raw)
        except Exception as exc:
            out = self.empty_result()
            out["parse_error"] = str(exc)
            return out


class BaseSQLiteRepository:
    """Lightweight thread-safe SQLite base class inherited by storage repositories."""

    def __init__(self, db_path: str | Path, schema_sql: str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(schema_sql)
            self._conn.commit()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def fetch_all(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def fetch_one(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def execute(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> sqlite3.Cursor:
        with self.tx() as conn:
            return conn.execute(sql, params)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
