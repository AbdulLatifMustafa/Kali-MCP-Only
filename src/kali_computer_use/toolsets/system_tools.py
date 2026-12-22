"""SystemToolset: Session, Safety, Filesystem, Transfer, System/Network, Command & Batch (16 tools)."""

from __future__ import annotations

import time
from typing import Any

from mcp.server.mcpserver import MCPServer

from ..core.base import BaseToolRegistrar, ok_json
from ..core.helpers import clamp


class SystemToolset(BaseToolRegistrar):
    """Handles VM lifecycle, safety controls, file ops, binary transfer, and command execution."""

    category = "system"

    def register(self, server: MCPServer) -> None:
        mgr = self.mgr

        # --- Session & Safety (4) ---

        @server.tool(name="kali_session_status", description="Return Kali VM state, GuestControl readiness, and control/E-Stop state.")
        def kali_session_status() -> str:
            return self.guarded_call("kali_session_status", {}, mgr.get_health_status)

        @server.tool(name="kali_session_reconnect", description="Re-establish the VirtualBox session handle for the Kali VM.")
        def kali_session_reconnect() -> str:
            return self.guarded_call("kali_session_reconnect", {}, mgr.reconnect)

        @server.tool(name="kali_get_audit_log", description="Retrieve recent redacted structured audit log entries.")
        def kali_get_audit_log(limit: int = 50, tool_filter: str | None = None) -> str:
            return self.guarded_call(
                "kali_get_audit_log", {"limit": limit, "tool_filter": tool_filter},
                lambda: {"entries": (entries := mgr.audit.get_recent(limit=limit, tool_filter=tool_filter)), "count": len(entries)},
            )

        @server.tool(
            name="kali_emergency_stop",
            description="IMMEDIATELY halt all automation, release held keys, cancel approvals until reset via monitor.cmd/reset_estop.cmd.",
        )
        def kali_emergency_stop(reason: str = "Emergency stop requested via MCP") -> str:
            data = mgr.trigger_emergency_stop(reason=reason, triggered_by="mcp")
            return ok_json(data, {"tool": "kali_emergency_stop", "permission_level": 1})

        # --- Filesystem & Binary Transfer (7) ---

        @server.tool(name="kali_list_directory", description="List files and directories inside Kali Linux.")
        def kali_list_directory(path: str = "~", show_hidden: bool = False) -> str:
            return self.guarded_call(
                "kali_list_directory", {"path": path, "show_hidden": show_hidden},
                lambda: mgr.ops.list_directory(path, show_hidden=show_hidden),
            )

        @server.tool(name="kali_read_file", description="Read a text file inside Kali with optional line range and byte cap (Level 4 for secrets).")
        def kali_read_file(
            path: str, start_line: int = 1, end_line: int | None = None,
            max_bytes: int = 131072, approval_id: str | None = None,
        ) -> str:
            return self.guarded_call(
                "kali_read_file", {"path": path, "start_line": start_line, "end_line": end_line, "max_bytes": max_bytes},
                lambda: mgr.ops.read_file(path, start_line=start_line, end_line=end_line, max_bytes=max_bytes),
                approval_id=approval_id,
            )

        @server.tool(name="kali_write_file", description="Create, overwrite, or append a text file inside Kali (Level 4 for system paths).")
        def kali_write_file(
            path: str, content: str, append: bool = False, create_parents: bool = True, approval_id: str | None = None,
        ) -> str:
            return self.guarded_call(
                "kali_write_file", {"path": path, "size": len(content), "append": append},
                lambda: mgr.ops.write_file(path, content, append=append, create_parents=create_parents),
                approval_id=approval_id,
                auth_params={"path": path, "content": content, "append": append, "create_parents": create_parents},
            )

        @server.tool(name="kali_search_files", description="Search files by name pattern or inside contents inside Kali (Level 4 for secrets/broad content search).")
        def kali_search_files(
            path: str, pattern: str, max_results: int = 100,
            content_search: bool = False, approval_id: str | None = None,
        ) -> str:
            return self.guarded_call(
                "kali_search_files", {"path": path, "pattern": pattern, "max_results": max_results, "content_search": content_search},
                lambda: mgr.ops.search_files(path, pattern, max_results=max_results, content_search=content_search),
                approval_id=approval_id,
            )

        @server.tool(name="kali_file_info", description="Inspect file/directory metadata and SHA-256 (for files <=20MB).")
        def kali_file_info(path: str) -> str:
            return self.guarded_call("kali_file_info", {"path": path}, lambda: mgr.ops.file_info(path))

        @server.tool(name="kali_copy_from", description="Copy binary/text file or directory from Kali guest to host with SHA-256.")
        def kali_copy_from(
            guest_path: str, host_path: str, recursive: bool = False,
            timeout_sec: float | None = None, approval_id: str | None = None,
        ) -> str:
            return self.guarded_call(
                "kali_copy_from", {"guest_path": guest_path, "host_path": host_path, "recursive": recursive},
                lambda: mgr.ops.copy_from(guest_path, host_path, timeout_sec=timeout_sec, recursive=recursive),
                approval_id=approval_id,
                auth_params={"guest_path": guest_path, "host_path": host_path, "recursive": recursive, "timeout_sec": timeout_sec},
            )

        @server.tool(name="kali_copy_to", description="Copy binary/text file or directory from host to Kali guest (Level 4 for system paths).")
        def kali_copy_to(
            host_path: str, guest_path: str, recursive: bool = False,
            timeout_sec: float | None = None, approval_id: str | None = None,
        ) -> str:
            return self.guarded_call(
                "kali_copy_to", {"host_path": host_path, "guest_path": guest_path, "recursive": recursive},
                lambda: mgr.ops.copy_to(host_path, guest_path, timeout_sec=timeout_sec, recursive=recursive),
                approval_id=approval_id,
                auth_params={"host_path": host_path, "guest_path": guest_path, "recursive": recursive, "timeout_sec": timeout_sec},
            )

        # --- System, Network, Service & Execution (5) ---

        @server.tool(name="kali_get_system_info", description="Return Kali OS version, kernel, CPU, RAM, disk, uptime, hostname, user.")
        def kali_get_system_info() -> str:
            return self.guarded_call("kali_get_system_info", {}, mgr.ops.get_system_info)

        @server.tool(name="kali_list_processes", description="List running processes in Kali sorted by memory usage.")
        def kali_list_processes(filter_text: str | None = None, limit: int = 50) -> str:
            return self.guarded_call(
                "kali_list_processes", {"filter_text": filter_text, "limit": limit},
                lambda: mgr.ops.list_processes(filter_text=filter_text, limit=limit),
            )

        @server.tool(name="kali_network_info", description="Return Kali network interfaces, IPs, routes, DNS, and listening sockets.")
        def kali_network_info() -> str:
            return self.guarded_call("kali_network_info", {}, mgr.ops.network_info)

        @server.tool(name="kali_service_status", description="Check systemd status of a service inside Kali (read-only).")
        def kali_service_status(service_name: str) -> str:
            return self.guarded_call("kali_service_status", {"service_name": service_name}, lambda: mgr.ops.service_status(service_name))

        @server.tool(
            name="kali_execute_command",
            description=(
                "Execute an authorized bash command inside Kali via GuestControl with true exit codes. "
                "Level 4 destructive/system commands require one-time approval_id via monitor.cmd/approve.cmd."
            ),
        )
        def kali_execute_command(
            command: str, timeout_sec: float | None = None,
            with_gui_env: bool = False, approval_id: str | None = None,
        ) -> str:
            def _run() -> dict[str, Any]:
                r = mgr.guest.run_shell(command, timeout_sec=timeout_sec, with_gui_env=with_gui_env)
                return {
                    "returncode": r.returncode, "stdout": r.stdout, "stderr": r.stderr,
                    "truncated": r.truncated, "timed_out": r.timed_out, "pid": r.guest_pid,
                }

            return self.guarded_call(
                "kali_execute_command", {"command": command, "timeout_sec": timeout_sec, "with_gui_env": with_gui_env},
                _run, approval_id=approval_id,
            )

        @server.tool(
            name="kali_run_batch",
            description="Execute up to 50 ordered actions (command/type_text/press_key/hotkey/sleep/focus_window/open_app) in one round-trip.",
        )
        def kali_run_batch(steps: list[dict[str, Any]], stop_on_error: bool = True, approval_id: str | None = None) -> str:
            def _op() -> dict[str, Any]:
                if not steps or not isinstance(steps, list):
                    raise ValueError("steps must be a non-empty list of action dicts")
                if len(steps) > 50:
                    raise ValueError("steps cannot exceed 50 items per batch")
                t0 = time.perf_counter()
                results: list[dict[str, Any]] = []
                failed_index: int | None = None
                for idx, step in enumerate(steps):
                    if not isinstance(step, dict):
                        raise ValueError(f"Step {idx} must be a dict")
                    stype = str(step.get("type", "")).strip().lower()
                    st_t0 = time.perf_counter()
                    entry: dict[str, Any] = {"index": idx, "type": stype, "ok": True}
                    try:
                        if stype == "command":
                            r = mgr.guest.run_shell(
                                str(step.get("command", "")),
                                timeout_sec=float(step.get("timeout_sec", 30.0)),
                                with_gui_env=bool(step.get("with_gui_env", False)),
                            )
                            entry.update({"returncode": r.returncode, "stdout": r.stdout, "stderr": r.stderr, "timed_out": r.timed_out, "ok": r.returncode == 0 and not r.timed_out})
                        elif stype == "type_text":
                            txt = str(step.get("text", ""))
                            pe = bool(step.get("press_enter", False))
                            detail = mgr.inputs.type_text(txt, press_enter=pe) if all(32 <= ord(ch) <= 126 or ch in "\n\t" for ch in txt) else {"returncode": mgr.guest.type_unicode_text(txt, press_enter=pe).returncode, "unicode": True}
                            entry["detail"] = detail
                        elif stype == "press_key":
                            entry["detail"] = mgr.inputs.press_key(str(step.get("key", "")), count=int(step.get("count", 1)))
                        elif stype == "hotkey":
                            keys = step.get("keys")
                            if not isinstance(keys, list) or not keys:
                                raise ValueError(f"Step {idx} hotkey requires non-empty 'keys' list")
                            entry["detail"] = mgr.inputs.hotkey([str(k) for k in keys])
                        elif stype == "sleep":
                            sec = clamp(float(step.get("seconds", 0.5)), 0.0, 30.0)
                            time.sleep(sec)
                            entry["slept_sec"] = sec
                        elif stype == "focus_window":
                            entry["detail"] = mgr.windows.focus_window(str(step.get("window_identifier", "")))
                        elif stype == "open_app":
                            args = step.get("args")
                            entry["detail"] = mgr.windows.open_application(str(step.get("application", "")), [str(a) for a in args] if isinstance(args, list) else None)
                        else:
                            raise ValueError(f"Unsupported batch step type '{stype}' at index {idx}")
                    except Exception as exc:
                        entry["ok"] = False
                        entry["error"] = str(exc)
                    entry["duration_ms"] = round((time.perf_counter() - st_t0) * 1000.0, 2)
                    results.append(entry)
                    if not entry["ok"]:
                        failed_index = idx
                        if stop_on_error:
                            break
                return {
                    "total_steps": len(steps), "completed_steps": len(results),
                    "all_ok": failed_index is None, "failed_index": failed_index,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2), "results": results,
                }

            return self.guarded_call("kali_run_batch", {"steps": steps, "stop_on_error": stop_on_error}, _op, approval_id=approval_id)
