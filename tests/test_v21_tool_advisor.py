"""Tests for v2.1/v2.2 Tool Intelligence, AI Learning Memory & Engineering Team Orchestrator."""

from __future__ import annotations

import asyncio
import json

from kali_computer_use.intelligence.tool_advisor import TOOL_GUIDE_MAP
from kali_computer_use.mcp_server import build_server
from kali_computer_use.permissions import TOOL_LEVELS


def _content(res):
    return res.content if hasattr(res, "content") else res


def test_tool_catalog_covers_100_percent_of_live_58_mcp_tools(tmp_config, session_mgr) -> None:
    srv, _ = build_server(tmp_config, session_manager=session_mgr)
    tools = asyncio.run(srv.list_tools())
    live_names = {t.name for t in tools}

    assert len(live_names) == 58
    assert set(TOOL_LEVELS.keys()) == live_names
    assert set(TOOL_GUIDE_MAP.keys()) == live_names

    res = json.loads(_content(asyncio.run(srv.call_tool("kali_tool_catalog", {"include_vm_tools": False})))[0].text)
    assert res["ok"] is True
    assert res["data"]["coverage_complete"] is True
    assert res["data"]["total_mcp_tools"] == 58


def test_recommend_tools_english_workflows(tmp_config, session_mgr) -> None:
    srv, _ = build_server(tmp_config, session_manager=session_mgr)

    r_web = json.loads(_content(asyncio.run(srv.call_tool("kali_recommend_tools", {
        "goal": "scan authorized web target and verify findings",
        "target_url": "http://127.0.0.1:8080",
    })))[0].text)
    assert r_web["ok"] is True
    assert r_web["data"]["workflow_type"] == "authorized_web_assessment"
    assert any(s["tool"] == "kali_team_run" for s in r_web["data"]["recommended_steps"])

    r_vid = json.loads(_content(asyncio.run(srv.call_tool("kali_recommend_tools", {
        "goal": "record real desktop video demo",
    })))[0].text)
    assert r_vid["data"]["workflow_type"] == "live_video_demo"

    r_bin = json.loads(_content(asyncio.run(srv.call_tool("kali_recommend_tools", {
        "goal": "transfer mp4 file from kali to windows",
    })))[0].text)
    assert r_bin["data"]["workflow_type"] == "binary_file_transfer"

    r_fix = json.loads(_content(asyncio.run(srv.call_tool("kali_recommend_tools", {
        "goal": "verify fix and retest after patch",
    })))[0].text)
    assert r_fix["data"]["workflow_type"] == "closed_loop_remediation"

    r_team = json.loads(_content(asyncio.run(srv.call_tool("kali_recommend_tools", {
        "goal": "inspect team learning telemetry",
    })))[0].text)
    assert r_team["data"]["workflow_type"] == "team_learning"


def test_ai_learning_telemetry_and_team_run_end_to_end(tmp_config, session_mgr) -> None:
    session_mgr.state.set_permission_level(3)
    srv, _ = build_server(tmp_config, session_manager=session_mgr)

    # 1. Teach a lesson via kali_learn_feedback
    lrn = json.loads(_content(asyncio.run(srv.call_tool("kali_learn_feedback", {
        "topic": "cookie_check",
        "lesson": "Always verify missing HttpOnly alongside CSP headers.",
        "tool_name": "kali_verify_finding",
        "workflow_type": "authorized_web_assessment",
        "outcome": "success",
        "confidence_boost": 0.15,
    })))[0].text)
    assert lrn["ok"] is True

    # 2. Check recommend_tools surfaces the learned lesson
    rec = json.loads(_content(asyncio.run(srv.call_tool("kali_recommend_tools", {
        "goal": "scan web target",
        "target_url": "http://127.0.0.1:8080",
    })))[0].text)
    assert any("HttpOnly" in item["lesson"] for item in rec["data"]["learned_lessons"])

    # 3. Run integrated 5-role Engineering Team pipeline (without active scan URL)
    trun = json.loads(_content(asyncio.run(srv.call_tool("kali_team_run", {
        "goal": "review existing security state and export report",
        "verify_top_n": 0,
        "export_format": "md",
    })))[0].text)
    assert trun["ok"] is True
    assert trun["data"]["status"] == "completed"
    assert len(trun["data"]["roles"]) == 5

    # 4. Verify live tool telemetry + stored lessons in kali_team_status
    tst = json.loads(_content(asyncio.run(srv.call_tool("kali_team_status", {})))[0].text)
    assert tst["ok"] is True
    assert tst["data"]["stored_lessons_count"] >= 1
    assert tst["data"]["telemetry_tools_tracked"] >= 2
    assert len(tst["data"]["recent_team_runs"]) >= 1
