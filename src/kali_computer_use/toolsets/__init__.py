"""Modular MCP toolsets inheriting from BaseToolRegistrar (58 tools total)."""

from __future__ import annotations

from typing import Any

from mcp.server.mcpserver import MCPServer

from ..core.base import BaseToolRegistrar
from .desktop_tools import DesktopToolset
from .security_tools import SecurityToolset
from .system_tools import SystemToolset
from .workflow_tools import WorkflowToolset

TOOLSET_CLASSES: tuple[type[BaseToolRegistrar], ...] = (
    DesktopToolset,
    SystemToolset,
    WorkflowToolset,
    SecurityToolset,
)


def register_all_toolsets(server: MCPServer, mgr: Any) -> list[BaseToolRegistrar]:
    """Instantiate and register every modular toolset cleanly."""
    instances = [cls(mgr) for cls in TOOLSET_CLASSES]
    for ts in instances:
        ts.register(server)
    return instances


__all__ = [
    "TOOLSET_CLASSES",
    "DesktopToolset",
    "SystemToolset",
    "WorkflowToolset",
    "SecurityToolset",
    "register_all_toolsets",
]
