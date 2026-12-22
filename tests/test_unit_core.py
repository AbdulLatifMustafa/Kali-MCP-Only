"""Unit tests for permissions, emergency stop, audit logging, scancodes, and screenshot diff."""

from __future__ import annotations

import pytest

from kali_computer_use.audit import AuditLogger
from kali_computer_use.config import redact_secrets
from kali_computer_use.permissions import (
    PermissionManager,
    classify_command,
)
from kali_computer_use.scancodes import (
    combo_to_scancodes,
    has_non_ascii,
    text_to_scancodes,
)
from kali_computer_use.state import (
    AutomationPausedError,
    ControlStateStore,
    EmergencyStopActiveError,
)


def test_secret_redaction() -> None:
    payload = {
        "username": "kali",
        "password": "super-secret-password",
        "nested": {"api_key": "123456", "cmd": "curl -H 'Authorization: Bearer abcDEF123' https://x"},
    }
    cleaned = redact_secrets(payload)
    assert cleaned["username"] == "kali"
    assert cleaned["password"] == "***REDACTED***"
    assert cleaned["nested"]["api_key"] == "***REDACTED***"
    assert "abcDEF123" not in cleaned["nested"]["cmd"]


def test_scancodes_ascii_and_hotkeys() -> None:
    codes = text_to_scancodes("Ab1!")
    assert len(codes) >= 8
    chord = combo_to_scancodes(["ctrl", "alt", "t"])
    # Press 3 keys, release 3 keys -> 6 scancodes
    assert len(chord) == 6
    assert has_non_ascii("caf\u00e9 \u2014 \u00fcber") is True
    assert has_non_ascii("hello") is False
    with pytest.raises(ValueError):
        text_to_scancodes("caf\u00e9")


def test_permission_levels_and_destructive_classification(tmp_path) -> None:
    store = ControlStateStore(tmp_path / "state.json", default_permission_level=1)
    pm = PermissionManager(store)

    # At Level 1: read allowed, mouse denied, emergency stop allowed
    assert pm.evaluate("kali_screenshot").allowed is True
    assert pm.evaluate("kali_emergency_stop").allowed is True
    d_mouse = pm.evaluate("kali_mouse_click", {"x": 10, "y": 10})
    assert d_mouse.allowed is False
    assert d_mouse.approval_status == "denied"

    # At Level 2: mouse allowed, Level 3 command creates approval request
    store.set_permission_level(2)
    assert pm.evaluate("kali_mouse_click", {"x": 10, "y": 10}).allowed is True
    d_cmd = pm.evaluate("kali_execute_command", {"command": "whoami"})
    assert d_cmd.allowed is False
    assert d_cmd.approval_status == "approval_required"
    assert d_cmd.approval_id is not None

    # One-time human approval token unlocks exactly once
    store.decide_approval(d_cmd.approval_id, approve=True)
    assert pm.evaluate("kali_execute_command", {"command": "whoami"}, approval_id=d_cmd.approval_id).allowed is True
    assert pm.evaluate("kali_execute_command", {"command": "whoami"}, approval_id=d_cmd.approval_id).allowed is False

    # Level 3 still blocks Level 4 destructive commands without explicit token
    store.set_permission_level(3)
    assert pm.evaluate("kali_execute_command", {"command": "ls -la /tmp"}).allowed is True
    lvl, reason = classify_command("rm -rf /tmp/test")
    assert lvl == 4 and reason is not None
    d_rm = pm.evaluate("kali_execute_command", {"command": "rm -rf /tmp/test"})
    assert d_rm.allowed is False
    assert d_rm.required_level == 4
    assert d_rm.approval_status == "approval_required"

    # Sensitive sudo / apt / chmod / firewall changes classified as Level 4
    for bad_cmd in [
        "sudo id", "apt install nmap", "apt update", "chmod 777 /etc/passwd", "iptables -F",
        "iptables -t nat -F", "ufw disable", "nft flush ruleset", "firewall-cmd --add-port=80/tcp", "reboot",
    ]:
        assert classify_command(bad_cmd)[0] == 4

    # Routine inspection commands stay Level 3 (no false positives)
    for ok_cmd in [
        "apt list --installed", "apt search nmap", "systemctl status ssh", "sudo -l", "ls -la /tmp",
        "iptables -L -n", "ufw status verbose", "nft list ruleset", "firewall-cmd --list-all",
    ]:
        assert classify_command(ok_cmd)[0] == 3

    # Sensitive path write protection
    from kali_computer_use.permissions import classify_write_path
    assert classify_write_path("/home/kali/test.txt")[0] == 3
    assert classify_write_path("/etc/hosts")[0] == 4
    assert classify_write_path("/boot/grub/grub.cfg")[0] == 4


def test_emergency_stop_no_auto_resume(tmp_path) -> None:
    store = ControlStateStore(tmp_path / "state.json", default_permission_level=2)
    req = store.create_approval_request("kali_execute_command", 3, "test", "whoami")

    store.trigger_emergency_stop("test stop", triggered_by="pytest")
    st = store.read()
    assert st.emergency_stop is True
    assert st.paused is True
    assert st.pending_approvals[req.approval_id].status == "denied"

    with pytest.raises(EmergencyStopActiveError):
        store.assert_can_act()

    # Cannot resume while emergency stop is active
    with pytest.raises(EmergencyStopActiveError):
        store.set_paused(False)

    # Manual reset clears emergency stop
    store.reset_emergency_stop()
    store.assert_can_act()

    # Pause alone blocks actions until resumed
    store.set_paused(True)
    with pytest.raises(AutomationPausedError):
        store.assert_can_act()
    store.set_paused(False)
    store.assert_can_act()


def test_audit_logger_rotation_and_redaction(tmp_path) -> None:
    log_file = tmp_path / "audit.jsonl"
    logger = AuditLogger(log_file, max_bytes=65536, backup_count=2)
    logger.log(
        tool_name="kali_execute_command",
        target_vm="Kali",
        permission_level=3,
        approval_status="human_approved",
        parameters={"command": "echo hi", "password": "secret"},
        result="ok",
        duration_ms=12.34,
    )
    rec = logger.get_recent(limit=5)[0]
    assert rec["parameters"]["password"] == "***REDACTED***"
    assert rec["result"] == "ok"

    # Force small rotation check by temporarily lowering max_bytes
    logger.max_bytes = 100
    for i in range(10):
        logger.log(
            tool_name="kali_screenshot",
            target_vm="Kali",
            permission_level=1,
            approval_status="auto_approved",
            parameters={"i": i},
            result="ok",
        )
    assert log_file.with_suffix(".jsonl.1").is_file()
    assert log_file.with_suffix(".jsonl.2").is_file()
    entries = logger.get_recent(limit=20)
    # 1 active log + 2 backups, 1 line each because max_bytes=100 < line length
    assert len(entries) == 3
