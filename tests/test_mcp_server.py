"""Tests for MCP server startup, tool discovery (all 20 tools), execution, E-Stop, and permissions."""

from __future__ import annotations

import asyncio
import json

from kali_computer_use.mcp_server import build_server

EXPECTED_TOOLS = {
    "kali_screenshot",
    "kali_get_screen_info",
    "kali_get_active_window",
    "kali_list_windows",
    "kali_mouse_move",
    "kali_mouse_click",
    "kali_mouse_double_click",
    "kali_mouse_scroll",
    "kali_mouse_drag",
    "kali_type_text",
    "kali_press_key",
    "kali_hotkey",
    "kali_open_application",
    "kali_focus_window",
    "kali_close_window",
    "kali_session_status",
    "kali_session_reconnect",
    "kali_execute_command",
    "kali_get_audit_log",
    "kali_emergency_stop",
    "kali_list_directory",
    "kali_read_file",
    "kali_write_file",
    "kali_search_files",
    "kali_file_info",
    "kali_get_system_info",
    "kali_list_processes",
    "kali_network_info",
    "kali_service_status",
    "kali_wait_for_screen_change",
    "kali_task_create",
    "kali_task_status",
    "kali_task_update_step",
    "kali_task_resume",
    "kali_task_list",
    "kali_visual_inspect",
    "kali_verify_action",
    "kali_diagnose_and_recover",
    "kali_evidence_record",
    "kali_evidence_summary",
    "kali_copy_from",
    "kali_copy_to",
    "kali_record_screen",
    "kali_run_batch",
    "kali_scope_status",
    "kali_scope_apply",
    "kali_parsed_scan",
    "kali_verify_finding",
    "kali_finding_list",
    "kali_attack_graph",
    "kali_retest_finding",
    "kali_export_report",
    "kali_tool_catalog",
    "kali_recommend_tools",
    "kali_engineering_brief",
    "kali_learn_feedback",
    "kali_team_status",
    "kali_team_run",
}


def test_mcp_discovers_all_58_tools(tmp_config, session_mgr) -> None:
    server, _ = build_server(tmp_config, session_manager=session_mgr)
    tools = asyncio.run(server.list_tools())
    names = {t.name for t in tools}
    assert EXPECTED_TOOLS == names
    assert len(names) == 58


def _content(result):
    return result.content if hasattr(result, "content") else result


def test_mcp_tool_flows_and_visual_change(tmp_config, session_mgr, fake_vbox, fake_guest) -> None:
    server, _ = build_server(tmp_config, session_manager=session_mgr)

    # 1. Capture two screenshots and verify change detection
    res1 = _content(asyncio.run(server.call_tool("kali_screenshot", {})))
    assert len(res1) >= 2
    assert res1[0].type == "image"
    meta1 = json.loads(res1[1].text)
    assert meta1["ok"] is True
    assert meta1["data"]["original_width"] == 1920

    fake_vbox.frame_rect = (100, 100, 400, 400)
    res2 = _content(asyncio.run(server.call_tool("kali_screenshot", {"format": "jpeg", "quality": 80, "max_width": 800})))
    meta2 = json.loads(res2[1].text)
    assert meta2["ok"] is True
    assert meta2["data"]["output_width"] == 800
    assert meta2["data"]["change_ratio"] > 0.0

    # 2. Mouse move, click, double-click, scroll, drag
    for tool_name, args in [
        ("kali_mouse_move", {"x": 200, "y": 300}),
        ("kali_mouse_click", {"x": 200, "y": 300, "button": "left"}),
        ("kali_mouse_double_click", {"x": 200, "y": 300}),
        ("kali_mouse_scroll", {"dy": -3, "x": 200, "y": 300}),
        ("kali_mouse_drag", {"start_x": 100, "start_y": 100, "end_x": 300, "end_y": 300, "steps": 4}),
    ]:
        out = _content(asyncio.run(server.call_tool(tool_name, args)))
        payload = json.loads(out[0].text)
        assert payload["ok"] is True, f"{tool_name} failed: {payload}"
    assert len(fake_vbox.mouse_events) > 5

    # 3. Keyboard ASCII + Unicode + hotkey (qterminal is active, so Level 4 approval is required)
    out_ascii_blk = json.loads(_content(asyncio.run(server.call_tool("kali_type_text", {"text": "ls -la", "press_enter": True})))[0].text)
    assert out_ascii_blk["ok"] is False and out_ascii_blk["error"]["required_level"] == 4
    session_mgr.state.decide_approval(out_ascii_blk["error"]["approval_id"], approve=True)
    out_ascii = json.loads(_content(asyncio.run(server.call_tool("kali_type_text", {"text": "ls -la", "press_enter": True, "approval_id": out_ascii_blk["error"]["approval_id"]})))[0].text)
    assert out_ascii["ok"] is True and out_ascii["data"]["method"] in ("guestcontrol_unicode", "vbox_scancodes")

    # Non-terminal window allows ASCII typing and benign shortcut (ctrl+l) at Level 2;
    # Unicode clipboard paste and terminal-launcher hotkey (ctrl+alt+t) require Level 4.
    orig_aw = session_mgr.permissions.active_window_fn
    session_mgr.permissions.active_window_fn = lambda: {"window_id": "5100", "title": "Mozilla Firefox", "process": "firefox-esr"}
    try:
        out_uni_blk = json.loads(_content(asyncio.run(server.call_tool("kali_type_text", {"text": "caf\u00e9 \u2014 \u00fcber", "press_enter": False})))[0].text)
        assert out_uni_blk["ok"] is False and out_uni_blk["error"]["required_level"] == 4
        session_mgr.state.decide_approval(out_uni_blk["error"]["approval_id"], approve=True)
        out_uni = json.loads(_content(asyncio.run(server.call_tool("kali_type_text", {"text": "caf\u00e9 \u2014 \u00fcber", "press_enter": False, "approval_id": out_uni_blk["error"]["approval_id"]})))[0].text)
        assert out_uni["ok"] is True and out_uni["data"]["method"] == "guestcontrol_unicode"
        assert ("caf\u00e9 \u2014 \u00fcber", False) in fake_guest.unicode_texts

        out_hk_blk = json.loads(_content(asyncio.run(server.call_tool("kali_hotkey", {"keys": ["ctrl", "alt", "t"]})))[0].text)
        assert out_hk_blk["ok"] is False and out_hk_blk["error"]["required_level"] == 4

        out_hk = json.loads(_content(asyncio.run(server.call_tool("kali_hotkey", {"keys": ["ctrl", "l"]})))[0].text)
        assert out_hk["ok"] is True
    finally:
        session_mgr.permissions.active_window_fn = orig_aw

    # 4. Window tools & app launching
    out_win = json.loads(_content(asyncio.run(server.call_tool("kali_list_windows", {})))[0].text)
    assert out_win["ok"] is True and out_win["data"]["count"] == 2

    out_act = json.loads(_content(asyncio.run(server.call_tool("kali_get_active_window", {})))[0].text)
    assert out_act["ok"] is True and out_act["data"]["process"] == "qterminal"

    out_app_blk = json.loads(_content(asyncio.run(server.call_tool("kali_open_application", {"application": "xfce4-terminal"})))[0].text)
    assert out_app_blk["ok"] is False and out_app_blk["error"]["required_level"] == 4

    out_app = json.loads(_content(asyncio.run(server.call_tool("kali_open_application", {"application": "firefox-esr"})))[0].text)
    assert out_app["ok"] is True and out_app["data"]["pid"] == 9999

    # 5. Unauthorized command rejected at Level 2, creates approval_id
    out_cmd = json.loads(_content(asyncio.run(server.call_tool("kali_execute_command", {"command": "uname -a"})))[0].text)
    assert out_cmd["ok"] is False
    assert out_cmd["error"]["code"] == "PERMISSION_DENIED"
    approval_id = out_cmd["error"]["approval_id"]
    session_mgr.state.decide_approval(approval_id, approve=True)

    out_cmd2 = json.loads(
        _content(asyncio.run(server.call_tool("kali_execute_command", {"command": "uname -a", "approval_id": approval_id})))[0].text
    )
    assert out_cmd2["ok"] is True and out_cmd2["data"]["returncode"] == 0

    # 6. Emergency stop immediately blocks input & releases VM keys
    out_estop = json.loads(_content(asyncio.run(server.call_tool("kali_emergency_stop", {"reason": "test"})))[0].text)
    assert out_estop["ok"] is True and out_estop["data"]["emergency_stop"] is True
    assert fake_vbox.released_keys >= 1

    out_blocked = json.loads(_content(asyncio.run(server.call_tool("kali_mouse_click", {"x": 5, "y": 5})))[0].text)
    assert out_blocked["ok"] is False and out_blocked["error"]["code"] == "EMERGENCY_STOP_ACTIVE"

    # 7. Audit log records actions & emergency stop
    out_audit = json.loads(_content(asyncio.run(server.call_tool("kali_get_audit_log", {"limit": 10})))[0].text)
    assert out_audit["ok"] is True and out_audit["data"]["count"] >= 5

    # 8. Session reconnect
    fake_vbox.disconnect()
    out_rc = json.loads(_content(asyncio.run(server.call_tool("kali_session_reconnect", {})))[0].text)
    assert out_rc["ok"] is True and out_rc["data"]["reconnected"] is True
