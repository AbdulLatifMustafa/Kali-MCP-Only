"""P0 security regression tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from kali_computer_use.mcp_server import build_server
from kali_computer_use.permissions import PermissionManager
from kali_computer_use.state import ControlStateStore


def _content(result):
    return result.content if hasattr(result, "content") else result


def test_approval_bound_to_canonical_command_params(tmp_path: Path) -> None:
    store = ControlStateStore(tmp_path / "state.json", default_permission_level=3)
    pm = PermissionManager(store)

    d_req = pm.evaluate("kali_execute_command", {"command": "rm /tmp/a"})
    assert d_req.allowed is False
    assert d_req.approval_id is not None
    store.decide_approval(d_req.approval_id, approve=True)

    # Approval for `rm /tmp/a` MUST NOT authorize `rm -rf /home`
    d_bad = pm.evaluate(
        "kali_execute_command",
        {"command": "rm -rf /home"},
        approval_id=d_req.approval_id,
    )
    assert d_bad.allowed is False

    # And the original token must remain usable for the exact approved command (or already denied? unconsumed!)
    d_ok = pm.evaluate(
        "kali_execute_command",
        {"command": "rm /tmp/a"},
        approval_id=d_req.approval_id,
    )
    assert d_ok.allowed is True
    assert d_ok.approval_status == "human_approved"

    # Reusing the consumed token fails
    d_reuse = pm.evaluate(
        "kali_execute_command",
        {"command": "rm /tmp/a"},
        approval_id=d_req.approval_id,
    )
    assert d_reuse.allowed is False


def test_approval_bound_to_write_file_content(tmp_config, session_mgr) -> None:
    srv, _ = build_server(tmp_config, session_manager=session_mgr)
    r1 = json.loads(_content(asyncio.run(srv.call_tool(
        "kali_write_file",
        {"path": "/etc/example.conf", "content": "safe=1"},
    )))[0].text)
    assert r1["ok"] is False
    aid = r1["error"]["approval_id"]
    session_mgr.state.decide_approval(aid, approve=True)

    # Same path, same length (6 bytes!), DIFFERENT content -> MUST BE BLOCKED!
    r_tampered = json.loads(_content(asyncio.run(srv.call_tool(
        "kali_write_file",
        {"path": "/etc/example.conf", "content": "evil=1", "approval_id": aid},
    )))[0].text)
    assert r_tampered["ok"] is False

    # Exact original content succeeds
    r_ok = json.loads(_content(asyncio.run(srv.call_tool(
        "kali_write_file",
        {"path": "/etc/example.conf", "content": "safe=1", "approval_id": aid},
    )))[0].text)
    assert r_ok["ok"] is True


def test_approval_bound_to_batch_steps(tmp_path: Path) -> None:
    store = ControlStateStore(tmp_path / "state.json", default_permission_level=3)
    pm = PermissionManager(store)

    orig_steps = [{"type": "command", "command": "rm /tmp/a"}]
    evil_steps = [{"type": "command", "command": "rm -rf /home"}]
    d_req = pm.evaluate("kali_run_batch", {"steps": orig_steps, "stop_on_error": True})
    assert d_req.allowed is False and d_req.approval_id is not None
    store.decide_approval(d_req.approval_id, approve=True)

    assert pm.evaluate(
        "kali_run_batch",
        {"steps": evil_steps, "stop_on_error": True},
        approval_id=d_req.approval_id,
    ).allowed is False

    assert pm.evaluate(
        "kali_run_batch",
        {"steps": orig_steps, "stop_on_error": True},
        approval_id=d_req.approval_id,
    ).allowed is True


def test_unbound_legacy_approval_fails_closed(tmp_path: Path) -> None:
    store = ControlStateStore(tmp_path / "state.json", default_permission_level=3)
    app = store.create_approval_request("kali_execute_command", 4, "legacy", "rm /tmp/a")
    store.decide_approval(app.approval_id, approve=True)
    assert store.consume_approval(app.approval_id, "kali_execute_command", params={"command": "rm /tmp/a"}) is False
