"""Tests for v1.4 MCP improvements:
1. True guest exit code extraction (fixes VirtualBox +32 offset).
2. Level 4 filter precision (avoids false positives like `httpd.shutdown()`).
3. Binary file transfer (`kali_copy_from` / `kali_copy_to`).
4. Screen recording (`kali_record_screen`) & batch execution (`kali_run_batch`).
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

from kali_computer_use.config import AppConfig
from kali_computer_use.guest_bridge import GuestBridge, GuestExecResult
from kali_computer_use.mcp_server import build_server
from kali_computer_use.permissions import PermissionManager, classify_command
from kali_computer_use.state import ControlStateStore


def _content(result):
    return result.content if hasattr(result, "content") else result


def test_guest_bridge_recovers_exact_exit_code_despite_vbox_offset() -> None:
    cfg = AppConfig(vm_name="Kali-Linux-Purple-2026.3", guest_username="kali", guest_channel="guestcontrol")
    gb = GuestBridge(cfg)

    for true_exit, vbox_rc in [(0, 0), (1, 33), (3, 35), (42, 74), (127, 126)]:
        def fake_run_exe(exe: str, args: list[str], _t=true_exit, _v=vbox_rc, **kwargs) -> GuestExecResult:
            cmd_str = args[1]
            mp = re.search(r"printf '(__KCU_PID_[0-9a-f]+:)%s__\\n'", cmd_str)
            mr = re.search(r"printf '(__KCU_RC_[0-9a-f]+:)%s__\\n'", cmd_str)
            assert mp is not None and mr is not None
            return GuestExecResult(
                returncode=_v,
                stdout="out\n",
                stderr=f"{mp.group(1)}999__\nreal_err\n{mr.group(1)}{_t}__\n",
            )

        with patch.object(gb, "run_executable", side_effect=fake_run_exe):
            res = gb.run_shell(f"exit {true_exit}")
        assert res.returncode == true_exit
        assert res.guest_pid == 999
        assert "__KCU_PID_" not in res.stderr
        assert "__KCU_RC_" not in res.stderr
        assert res.stderr == "real_err\n"


def test_level4_filter_no_false_positive_on_code_methods() -> None:
    safe_cmds = [
        "echo 'do not run shutdown or reboot here'",
        "grep shutdown /var/log/syslog",
    ]
    for cmd in safe_cmds:
        assert classify_command(cmd)[0] == 3, f"False positive Level 4 on: {cmd}"

    # Under the strict read-only allowlist, arbitrary python3/curl require Level 4 approval
    allowlist_blocked = [
        "python3 -c 'httpd.shutdown()'",
        "python3 -c 'srv.reboot(); os.unlink(\"x\")'",
        "curl -s http://127.0.0.1:8080/shutdown",
    ]
    for cmd in allowlist_blocked:
        assert classify_command(cmd)[0] == 4, f"Expected Level 4 under allowlist for: {cmd}"

    dangerous_cmds = [
        "shutdown -h now",
        "sudo shutdown -r now",
        "reboot",
        "ls && reboot",
        "/sbin/poweroff",
        "init 0",
        "$(reboot)",
        "rmdir /tmp/some_dir",
        "shred -u secret.txt",
        "unlink /tmp/file",
    ]
    for cmd in dangerous_cmds:
        assert classify_command(cmd)[0] == 4, f"Missed Level 4 on: {cmd}"


def test_copy_to_and_copy_from_permissions(tmp_path: Path) -> None:
    store = ControlStateStore(tmp_path / "state.json", default_permission_level=3)
    pm = PermissionManager(store)

    assert pm.evaluate("kali_copy_from", {"guest_path": "/home/kali/Videos/a.mp4", "host_path": "a.mp4"}).allowed is True
    assert pm.evaluate("kali_copy_to", {"host_path": "a.bin", "guest_path": "/tmp/a.bin"}).allowed is True
    d_sys = pm.evaluate("kali_copy_to", {"host_path": "hosts", "guest_path": "/etc/hosts"})
    assert d_sys.allowed is False
    assert d_sys.required_level == 4


def test_copy_from_and_copy_to_invoke_vboxmanage(tmp_path: Path) -> None:
    cfg = AppConfig(
        vm_name="Kali-Test",
        guest_username="kali",
        guest_password_env="KCU_TEST_PW",
        guest_channel="guestcontrol",
    )
    src_host = tmp_path / "payload.bin"
    src_host.write_bytes(b"\x00\x01\x02\xffDEMO")
    dst_host = tmp_path / "nested" / "out.mp4"

    gb = GuestBridge(cfg)
    mock_proc = MagicMock(returncode=0, stdout="", stderr="")

    with patch.dict("os.environ", {"KCU_TEST_PW": "secret"}), patch(
        "kali_computer_use.guest_bridge.subprocess.run", return_value=mock_proc
    ) as mrun:
        res_to = gb.copy_to(str(src_host), "/tmp/payload.bin")
        assert res_to["direction"] == "host_to_guest"
        assert res_to["size_bytes"] == 8
        assert res_to["sha256"]
        assert "copyto" in mrun.call_args.args[0]

        # Simulate VBoxManage creating dst_host during copyfrom
        def fake_copyfrom(cmd, **kwargs):
            dst_host.write_bytes(b"MP4DATA")
            return mock_proc

        mrun.side_effect = fake_copyfrom
        res_from = gb.copy_from("/home/kali/Videos/demo.mp4", str(dst_host))
        assert res_from["direction"] == "guest_to_host"
        assert res_from["size_bytes"] == 7
        assert res_from["sha256"]


def test_run_batch_executes_and_enforces_level4(tmp_config, session_mgr, fake_guest) -> None:
    session_mgr.state.set_permission_level(3)
    session_mgr.permissions.active_window_fn = lambda: {"window_id": "5100", "title": "Mozilla Firefox", "process": "firefox-esr"}
    server, _ = build_server(tmp_config, session_manager=session_mgr)

    # Normal batch runs in one round-trip
    res = _content(asyncio.run(server.call_tool("kali_run_batch", {
        "steps": [
            {"type": "command", "command": "whoami"},
            {"type": "sleep", "seconds": 0.01},
            {"type": "type_text", "text": "echo hi", "press_enter": True},
            {"type": "press_key", "key": "enter"},
            {"type": "hotkey", "keys": ["ctrl", "l"]},
        ]
    })))
    payload = json.loads(res[0].text)
    assert payload["ok"] is True
    assert payload["data"]["all_ok"] is True
    assert payload["data"]["completed_steps"] == 5

    # Batch containing a Level 4 command is blocked cleanly
    res_blk = _content(asyncio.run(server.call_tool("kali_run_batch", {
        "steps": [
            {"type": "command", "command": "whoami"},
            {"type": "command", "command": "rm -rf /tmp/nope"},
        ]
    })))
    blk_payload = json.loads(res_blk[0].text)
    assert blk_payload["ok"] is False
    assert blk_payload["error"]["code"] == "PERMISSION_DENIED"
    assert blk_payload["error"]["required_level"] == 4


def test_record_screen_status_and_validation(tmp_config, session_mgr, fake_guest) -> None:
    session_mgr.state.set_permission_level(3)
    server, _ = build_server(tmp_config, session_manager=session_mgr)
    orig = fake_guest.run_shell

    def fake_rec(cmd: str, **kwargs):
        if "python3 -c" in cmd and "base64 -d" in cmd:
            return GuestExecResult(returncode=0, stdout='{"recording": false, "last_output_path": null, "last_info": {}}', stderr="")
        return orig(cmd, **kwargs)

    fake_guest.run_shell = fake_rec
    res = _content(asyncio.run(server.call_tool("kali_record_screen", {"action": "status"})))
    payload = json.loads(res[0].text)
    assert payload["ok"] is True
    assert payload["data"]["recording"] is False
