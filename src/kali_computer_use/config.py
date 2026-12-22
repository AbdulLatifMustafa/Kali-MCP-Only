"""Configuration management and secret redaction utilities."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "config.json"
DEFAULT_DATA_DIR = PROJECT_ROOT / "data"

_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|auth)",
    re.IGNORECASE,
)
_NON_SECRET_AUTH_KEYS = frozenset({
    "authorization_state",
    "authorization_profile_id",
    "authorization_basis",
    "authorization_requirements",
    "auth_state",
    "auth_reason",
    "auth_level",
    "auth_level_name",
    "authorized_domains",
    "execution_authorized",
})


def redact_secrets(value: Any, _depth: int = 0) -> Any:
    """Recursively scrub sensitive fields from dicts/lists/strings before logging."""
    if _depth > 8:
        return "<max-depth>"
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            kl = str(k).lower()
            if _SENSITIVE_KEY_RE.search(kl) and kl not in _NON_SECRET_AUTH_KEYS:
                cleaned[k] = "***REDACTED***"
            else:
                cleaned[k] = redact_secrets(v, _depth + 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [redact_secrets(item, _depth + 1) for item in value]
    if isinstance(value, str):
        # Scrub common inline secrets like password=..., Bearer ..., SSH private keys
        s = re.sub(
            r"(?i)(password|passwd|token|api[_-]?key|secret)\s*([=:])\s*([^\s'\"&;]+)",
            r"\1\2***REDACTED***",
            value,
        )
        s = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-+/=]+", r"\1***REDACTED***", s)
        if "PRIVATE KEY-----" in s:
            return "***REDACTED_PRIVATE_KEY***"
        return s
    return value


class AppConfig(BaseModel):
    """Typed configuration for Kali-MCP-Only."""

    vm_name: str = "Kali-Linux-Purple-2026.3"
    vm_uuid: str = ""
    vboxmanage_path: str = r"C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

    default_permission_level: int = Field(default=3, ge=1, le=4)

    screenshot_format: Literal["png", "jpeg"] = "png"
    screenshot_quality: int = Field(default=85, ge=20, le=100)
    screenshot_max_width: int = Field(default=1600, ge=320, le=3840)
    screenshot_timeout_sec: float = Field(default=15.0, gt=0.5, le=60.0)

    action_timeout_sec: float = Field(default=20.0, gt=0.5, le=120.0)
    command_timeout_sec: float = Field(default=120.0, gt=1.0, le=600.0)
    command_max_output_bytes: int = Field(default=262144, ge=1024, le=4194304)

    guest_channel: Literal["guestcontrol", "none"] = "guestcontrol"
    guest_username: str = ""
    guest_password_env: str = "KALI_GUEST_PASSWORD"
    guest_password_file: str = ""
    guest_display: str = ":0"
    guest_xauthority: str = ""

    audit_max_bytes: int = Field(default=5_242_880, ge=65536)
    audit_backup_count: int = Field(default=5, ge=1, le=30)

    dashboard_host: str = "127.0.0.1"
    dashboard_port: int = Field(default=8765, ge=1024, le=65535)

    min_action_delay_ms: int = Field(default=80, ge=0, le=5000)
    post_action_wait_ms: int = Field(default=250, ge=0, le=10000)
    max_sequence_steps: int = Field(default=10, ge=1, le=50)

    data_dir: str = str(DEFAULT_DATA_DIR)
    config_path: str = ""

    @property
    def data_path(self) -> Path:
        return Path(self.data_dir)

    @property
    def state_file(self) -> Path:
        return self.data_path / "state.json"

    @property
    def audit_log_file(self) -> Path:
        return self.data_path / "audit.jsonl"

    @property
    def last_screenshot_file(self) -> Path:
        return self.data_path / "last_screenshot.png"

    def resolve_guest_password(self) -> str | None:
        """Load guest password from local env var or file; never exposed via MCP."""
        if self.guest_password_env:
            env_val = os.environ.get(self.guest_password_env)
            if env_val:
                return env_val
        if self.guest_password_file:
            p = Path(self.guest_password_file)
            if p.is_file():
                text = p.read_text(encoding="utf-8").strip()
                if text:
                    return text
        return None

    def to_safe_dict(self) -> dict[str, Any]:
        """Return config dictionary safe for display/telemetry (no secret values)."""
        data = self.model_dump()
        data["guest_password_configured"] = bool(self.resolve_guest_password())
        return redact_secrets(data)


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load config from JSON file with optional env override `KALI_CU_CONFIG`."""
    cfg_path = Path(path or os.environ.get("KALI_CU_CONFIG") or DEFAULT_CONFIG_PATH)
    raw: dict[str, Any] = {}
    if cfg_path.is_file():
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))

    # Allow env overrides for common settings
    env_data_dir = os.environ.get("KALI_CU_DATA_DIR")
    if env_data_dir:
        raw["data_dir"] = env_data_dir
    env_vm = os.environ.get("KALI_CU_VM_UUID") or os.environ.get("KALI_CU_VM_NAME")
    if os.environ.get("KALI_CU_VM_UUID"):
        raw["vm_uuid"] = os.environ["KALI_CU_VM_UUID"]
    if os.environ.get("KALI_CU_VM_NAME"):
        raw["vm_name"] = os.environ["KALI_CU_VM_NAME"]
    if os.environ.get("KALI_CU_PERMISSION_LEVEL"):
        raw["default_permission_level"] = int(os.environ["KALI_CU_PERMISSION_LEVEL"])
    _ = env_vm

    cfg = AppConfig.model_validate(raw)
    cfg.config_path = str(cfg_path)
    cfg.data_path.mkdir(parents=True, exist_ok=True)
    return cfg
