"""Slim MCP Server (stdio) for Kali-MCP-Only — delegates 58 tools to modular toolsets."""

from __future__ import annotations

import sys
from contextlib import asynccontextmanager

from mcp.server.mcpserver import MCPServer

from .config import AppConfig, load_config
from .session_manager import SessionManager
from .toolsets import register_all_toolsets

SERVER_INSTRUCTIONS = (
    "Kali-MCP-Only v3.0.0 (58 tools, English-only): Proof-Driven Cybersecurity, AI-Learning Team & VirtualBox MCP. "
    "PROTOCOL: "
    "1) Start complex sessions with kali_session_status + kali_scope_status + kali_engineering_brief + kali_team_status. "
    "2) Use kali_recommend_tools(goal) or run kali_team_run for integrated 5-role execution. "
    "3) Persist discoveries & false-positive lessons via kali_learn_feedback. "
    "4) Prefer structured tools (kali_parsed_scan / kali_team_run) over raw shell text dumps. "
    "5) Never report raw scanner lines as confirmed — prove via kali_verify_finding (replay + negative control + Ed25519 chain). "
    "6) Use kali_copy_from/kali_copy_to for binary files, never kali_read_file. "
    "7) Respect Hard Scope Guard (scope.json) and Level 4 approvals; call kali_emergency_stop on unexpected behavior."
)


def build_server(
    config: AppConfig | None = None,
    session_manager: SessionManager | None = None,
) -> tuple[MCPServer, SessionManager]:
    cfg = config or load_config()
    mgr = session_manager or SessionManager(cfg)

    @asynccontextmanager
    async def lifespan(_app: MCPServer):
        try:
            yield
        finally:
            if session_manager is None:
                mgr.close()

    server = MCPServer(
        name="Kali-MCP-Only",
        instructions=SERVER_INSTRUCTIONS,
        version="3.0.0",
        lifespan=lifespan,
    )
    register_all_toolsets(server, mgr)
    return server, mgr


def run_stdio_server(config_path: str | None = None) -> None:
    cfg = load_config(config_path)
    server, _mgr = build_server(cfg)
    print(
        f"[Kali-MCP-Only] Starting MCP stdio server v3.0.0 for VM '{cfg.vm_name}' "
        f"(permission level={cfg.default_permission_level})",
        file=sys.stderr,
        flush=True,
    )
    server.run(transport="stdio")
