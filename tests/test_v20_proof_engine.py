"""Unit tests for Kali-MCP-Only v2.0 Proof-Driven Security Engine (Zero-LLM)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from kali_computer_use.evidence.poc_bundler import create_poc_bundle
from kali_computer_use.intelligence import (
    build_attack_graph,
    check_outdated_versions,
    compute_confidence_score,
    compute_drift,
    generate_defense_bundle,
)
from kali_computer_use.mcp_server import build_server
from kali_computer_use.parsers import (
    parse_curl_response,
    parse_nikto_output,
    parse_nmap_output,
    parse_robots_txt,
    parse_whatweb_output,
)
from kali_computer_use.reporting.report_builder import build_report
from kali_computer_use.security.scope_guard import ScopeGuard, compute_scope_hmac
from kali_computer_use.storage.security_db import SecurityDB
from kali_computer_use.verification import (
    detect_soft_404,
    differential_verify,
    evaluate_evidence_gate,
    transition_state,
    verify_timing_anomaly,
)


def _content(result):
    return result.content if hasattr(result, "content") else result


def test_scope_guard_hmac_cidrs_ports_and_nftables(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("KCU_TEST_SCOPE_KEY", "super-secret-key")
    scope_data = {
        "enabled": True,
        "engagement_id": "test-eng",
        "valid_from": "2020-01-01T00:00:00Z",
        "valid_until": "2035-01-01T00:00:00Z",
        "allowed_cidrs": ["127.0.0.1/32", "10.10.0.0/16"],
        "allowed_domains": ["lab.local", "*.test.local"],
        "blocked_cidrs": ["169.254.169.254/32"],
        "allowed_ports": [80, 8080],
        "max_requests_per_sec": 15,
    }
    scope_data["hmac_sha256"] = compute_scope_hmac(scope_data, "super-secret-key")
    sp = tmp_path / "scope.json"
    sp.write_text(json.dumps(scope_data), encoding="utf-8")

    sg = ScopeGuard(sp, secret_env="KCU_TEST_SCOPE_KEY")
    assert sg.verify_signature()[0] is True
    assert sg.check_target("http://127.0.0.1:8080/").allowed is True
    assert sg.check_target("http://app.test.local:80/").allowed is True
    assert sg.check_target("http://8.8.8.8:80/").allowed is False
    assert sg.check_target("http://169.254.169.254:80/").allowed is False
    assert sg.check_target("http://127.0.0.1:9999/").allowed is False
    assert sg.check_command("nmap -p 80 8.8.8.8").allowed is False
    assert sg.check_command("curl -sI http://127.0.0.1:8080/").allowed is True
    nft = sg.render_nftables_rules()
    assert "table inet kcu_scope" in nft and "limit rate 15/second accept" in nft

    # Tampered scope must fail HMAC verification
    scope_data["allowed_cidrs"].append("0.0.0.0/0")
    sp.write_text(json.dumps(scope_data), encoding="utf-8")
    sg.reload()
    assert sg.check_target("http://127.0.0.1:8080/").allowed is False


def test_all_five_structured_parsers() -> None:
    nm_xml = (
        '<nmaprun version="7.993"><host><status state="up"/><address addr="127.0.0.1"/>'
        '<ports><port protocol="tcp" portid="8080"><state state="open"/>'
        '<service name="http" product="Apache httpd" version="2.4.58"/></port></ports></host></nmaprun>'
    )
    nm = parse_nmap_output(nm_xml)
    assert nm["open_ports_total"] == 1 and nm["hosts"][0]["ports"][0]["version"] == "2.4.58"

    curl_raw = (
        "HTTP/1.1 200 OK\r\nServer: Apache/2.4.58 (Debian)\r\nX-Powered-By: PHP/8.2.12\r\n"
        "Set-Cookie: LABSESSID=abc; path=/\r\n\r\n"
        "<html><head><title>Lab</title></head><body>Hello world</body></html>"
    )
    cp = parse_curl_response(curl_raw, elapsed_ms=12.3)
    assert cp["status_code"] == 200
    assert len(cp["insecure_cookies"]) == 1
    assert "content-security-policy" in cp["missing_security_headers"]
    assert cp["body_entropy"] > 0

    ww = parse_whatweb_output('[{"target":"http://127.0.0.1:8080/","http_status":200,"plugins":{"PHP":{"version":["8.2.12"]}}}]')
    assert ww["technologies"][0]["name"] == "PHP"

    nk = parse_nikto_output("+ Target IP: 127.0.0.1\n+ Target Port: 8080\n+ [000029] /: Cookie LABSESSID created without httponly flag.\n")
    assert nk["item_count"] == 1 and nk["items"][0]["id"] == "000029"

    rb = parse_robots_txt("User-agent: *\nDisallow: /admin/\nDisallow: /public-info/\n")
    assert "/admin/" in rb["interesting_paths"] and "/public-info/" not in rb["interesting_paths"]


def test_proof_engine_negative_control_zscore_soft404_and_state_machine() -> None:
    # Negative control: matching control => refuted
    bad = differential_verify(
        baseline_status=200, baseline_body="welcome to home page safe content",
        probe_status=404, probe_body="page not found generic error message",
        control_status=404, control_body="page not found generic error message",
    )
    assert bad["passed"] is False and bad["verdict"] == "REFUTED_CONTROL_MATCH"

    # Real difference vs both baseline and control => passed
    good = differential_verify(
        baseline_status=200, baseline_body="welcome guest login required please sign in",
        probe_status=200, probe_body="secret admin dashboard users list tokens dump table",
        control_status=403, control_body="forbidden access denied unauthorized request",
    )
    assert good["passed"] is True and good["diff_score"] >= 0.25

    # Soft-404 detection
    rnd = [{"status_code": 200, "body_preview": "sorry this page does not exist in our app"}]
    assert detect_soft_404(rnd, {"status_code": 200, "body_preview": "sorry this page does not exist in our app"}) is True
    assert detect_soft_404(rnd, {"status_code": 200, "body_preview": "admin control panel manage users"}) is False

    # Timing Modified Z-Score anomaly requires 2 consistent hits
    t_res = verify_timing_anomaly([100, 102, 98, 101, 99], [2100, 2250, 105])
    assert t_res["passed"] is True and t_res["anomalous_hits"] == 2
    assert verify_timing_anomaly([100, 102, 98, 101, 99], [2100, 104, 103])["passed"] is False

    # Evidence gate & state transitions
    ok, missing = evaluate_evidence_gate(has_request=True, has_response=True, has_repro_command=True, has_sha256_chain=True)
    assert ok and not missing
    assert transition_state(tool_count=2, repro_ok=True, diff_passed=True, evidence_gate_ok=True) == "VERIFIED"
    assert transition_state(tool_count=1, repro_ok=True, diff_passed=False, evidence_gate_ok=True) == "REFUTED"


def test_sqlite_hash_chain_tamper_detection_graph_drift_and_reports(tmp_path: Path) -> None:
    db = SecurityDB(tmp_path / "security.db")
    try:
        eid = db.ensure_engagement("eng-1", "Owner", "abc")
        tid = db.upsert_target(eid, "http://127.0.0.1:8080", "127.0.0.1", 8080)
        f1, new1 = db.upsert_finding(
            target_id=tid, fingerprint_key="fp1", category="cookie_missing_flags",
            title="Cookie missing HttpOnly", severity="MEDIUM", source_tool="curl",
            cwe="CWE-614", repro_command="curl -sSi http://127.0.0.1:8080/",
        )
        f2, _ = db.upsert_finding(
            target_id=tid, fingerprint_key="fp2", category="missing_security_headers",
            title="Missing CSP", severity="LOW", source_tool="curl",
            cwe="CWE-693", repro_command="curl -sSi http://127.0.0.1:8080/",
        )
        assert new1 is True
        # Dedup check
        f1_dup, new1_dup = db.upsert_finding(
            target_id=tid, fingerprint_key="fp1", category="cookie_missing_flags",
            title="Cookie missing HttpOnly", severity="MEDIUM", source_tool="nikto",
        )
        assert f1_dup == f1 and new1_dup is False

        conf, brk = compute_confidence_score(tool_count=2, repro_ok=True, deterministic_proof=True, evidence_gate_ok=True)
        assert conf > 0.9 and brk
        db.update_finding_state(f1, status="VERIFIED", confidence_score=conf, breakdown=brk)
        db.update_finding_state(f2, status="VERIFIED", confidence_score=0.82, breakdown=["ok"])

        # Attack graph correlates missing CSP + weak cookie
        edges, risks = build_attack_graph(db.list_findings(target_id=tid))
        assert len(edges) == 1 and edges[0]["relation"] == "amplifies_session_hijacking"
        db.replace_attack_edges(tid, edges)
        assert risks[f1] > 0

        # Outdated version advisory
        assert len(check_outdated_versions("Apache/2.4.58 PHP/8.2.12")) == 2

        # Drift detection
        drift = compute_drift(db.list_findings(target_id=tid), {"fp1", "fp_new"})
        assert drift["new_count"] == 1 and drift["remediated_count"] == 1

        # PoC bundle + SHA-256 chain + report export
        bundle = create_poc_bundle(
            db, tmp_path / "poc", db.get_finding(f1),
            raw_request="GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
            raw_response="HTTP/1.1 200 OK\r\nSet-Cookie: A=1\r\n\r\n",
        )
        assert bundle["artifacts_count"] >= 7
        assert db.verify_evidence_chain()["integrity_ok"] is True

        for fmt in ("md", "html", "json"):
            rep = build_report(db, tmp_path / "reports", fmt=fmt)
            assert Path(rep["path"]).is_file()

        # Tampering 1 byte inside bundled evidence MUST break chain verification!
        req_file = Path(bundle["bundle_dir"]) / "request.txt"
        req_file.write_text("TAMPERED", encoding="utf-8")
        assert db.verify_evidence_chain()["integrity_ok"] is False
    finally:
        db.close()


def test_mcp_scope_apply_requires_level4_and_scope_blocks_external_ip(tmp_config, session_mgr) -> None:
    session_mgr.state.set_permission_level(3)
    # Write a strict scope file on session_mgr
    sp = Path(tmp_config.data_dir) / "scope.json"
    sp.write_text(json.dumps({
        "enabled": True,
        "allowed_cidrs": ["127.0.0.1/32"],
        "allowed_domains": ["localhost"],
        "allowed_ports": [80, 8080],
    }), encoding="utf-8")
    session_mgr.scope = ScopeGuard(sp)

    srv, _ = build_server(tmp_config, session_manager=session_mgr)

    # kali_scope_apply MUST require Level 4
    r_app = json.loads(_content(asyncio.run(srv.call_tool("kali_scope_apply", {})))[0].text)
    assert r_app["ok"] is False and r_app["error"]["required_level"] == 4

    # Out-of-scope IP command MUST be blocked by Hard Scope Guard
    r_ext = json.loads(_content(asyncio.run(srv.call_tool("kali_execute_command", {"command": "nmap -p 80 8.8.8.8"})))[0].text)
    assert r_ext["ok"] is False and "Scope Guard" in r_ext["error"]["message"]
