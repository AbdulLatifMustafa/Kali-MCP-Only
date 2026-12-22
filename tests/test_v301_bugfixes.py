"""Regression tests for all 8 bugs fixed in the v3.0.1 deep code review."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from kali_computer_use.guest_bridge import GuestExecResult
from kali_computer_use.mcp_server import build_server
from kali_computer_use.scanner.pipeline import SecurityPipeline
from kali_computer_use.security.scope_guard import ScopeGuard
from kali_computer_use.storage.security_db import SecurityDB


def test_suricata_sid_is_deterministic_across_processes() -> None:
    src = str(Path(__file__).resolve().parent.parent / "src")
    code = (
        f"import sys; sys.path.insert(0, {src!r}); "
        "from kali_computer_use.intelligence.remediation import generate_defense_bundle; "
        "print(generate_defense_bundle({'finding_id': 'fnd_abc123', 'category': 'cookie_missing_flags', 'title': 't'})['suricata_rule'])"
    )
    out1 = subprocess.check_output([sys.executable, "-c", code], env={**os.environ, "PYTHONHASHSEED": "1"}, text=True).strip()
    out2 = subprocess.check_output([sys.executable, "-c", code], env={**os.environ, "PYTHONHASHSEED": "999"}, text=True).strip()
    assert out1 == out2


def test_scope_guard_decodes_obfuscated_ip_even_with_wildcard_domain(tmp_path: Path) -> None:
    sp = tmp_path / "scope.json"
    sp.write_text(json.dumps({
        "enabled": True,
        "allowed_cidrs": ["127.0.0.1/32"],
        "allowed_domains": ["*.local"],
        "blocked_cidrs": ["169.254.169.254/32"],
        "allowed_ports": [80, 8080],
    }), encoding="utf-8")
    sg = ScopeGuard(sp)
    for obf in ("http://0x08080808/", "http://134744072/", "http://010.010.010.010/"):
        r = sg.check_target(obf)
        assert r.allowed is False
        assert "8.8.8.8" in r.reason


def test_audit_log_tool_reads_file_only_once(tmp_config, session_mgr) -> None:
    srv, _ = build_server(tmp_config, session_manager=session_mgr)
    calls = {"n": 0}
    orig = session_mgr.audit.get_recent

    def counted(*args, **kwargs):
        calls["n"] += 1
        return orig(*args, **kwargs)

    with patch.object(session_mgr.audit, "get_recent", side_effect=counted):
        res = asyncio.run(srv.call_tool("kali_get_audit_log", {"limit": 5}))
    payload = json.loads(res.content[0].text)
    assert payload["ok"] is True
    assert calls["n"] == 1


def test_verify_specific_header_cookie_no_retest_poisoning_and_honest_calibration(tmp_path: Path, fake_guest) -> None:
    db = SecurityDB(tmp_path / "sec.db")
    sp = tmp_path / "scope.json"
    sp.write_text(json.dumps({"enabled": True, "allowed_cidrs": ["127.0.0.1/32"], "allowed_ports": [8080]}), encoding="utf-8")
    sg = ScopeGuard(sp)
    pipe = SecurityPipeline(fake_guest, db, sg, tmp_path / "poc")

    try:
        eid = db.ensure_engagement("e1")
        tid = db.upsert_target(eid, "http://127.0.0.1:8080", "127.0.0.1", 8080)

        # Finding specifically targets X-Powered-By header
        fid, _ = db.upsert_finding(
            target_id=tid, fingerprint_key="fp_xpb", category="version_disclosure",
            title="Header X-Powered-By exposed", severity="LOW", source_tool="curl",
            repro_command="curl -sI http://127.0.0.1:8080/",
            details={"header": "x-powered-by"},
        )
        # Pre-verification confidence is 0.42 and healthy 200 baseline exists
        db.update_finding_state(fid, status="OBSERVED", confidence_score=0.42, breakdown=["prior"])
        db.upsert_baseline_stat(
            tid, "/", sample_count=3, median_ms=10.0, mad_ms=1.0, mean_ms=10.0, stddev_ms=1.0,
            status_mode=200, norm_body_sha256="abc",
        )

        # After fix: Server header remains, but X-Powered-By is GONE!
        fake_guest.run_shell = lambda cmd, **kw: GuestExecResult(
            0, "HTTP/1.1 200 OK\r\nServer: Apache\r\n\r\n<html>ok</html>", ""
        )

        # Retest MUST recognize X-Powered-By is fixed (REMEDIATED) and NOT poison counter_evidence/calibration!
        ret = pipe.retest_finding(fid)
        assert ret["status"] == "REMEDIATED" and ret["fixed"] is True
        assert db.count_counter_evidence(fid) == 0
        assert db.get_calibration_stats()["sample_count"] == 0

        # Signed finding.json must match final status!
        # Now run a normal verify when X-Powered-By IS present (with captured curl -v request stderr)
        fake_guest.run_shell = lambda cmd, **kw: GuestExecResult(
            0,
            "HTTP/1.1 200 OK\r\nServer: Apache\r\nX-Powered-By: PHP/8.2\r\n\r\n<html>ok</html>",
            "> GET / HTTP/1.1\r\n> Host: 127.0.0.1:8080\r\n> User-Agent: curl/8.9.1\r\n> \r\n",
        )
        ver = pipe.verify_finding(fid)
        signed_finding = json.loads((Path(ver["bundle"]["bundle_dir"]) / "finding.json").read_text(encoding="utf-8"))
        assert signed_finding["status"] == ver["status"]
        # Re-verifying the SAME finding twice must preserve immutable SHA-256 hash chain!
        ver2 = pipe.verify_finding(fid)
        assert ver2["bundle"]["bundle_dir"] != ver["bundle"]["bundle_dir"]
        assert db.verify_evidence_chain()["integrity_ok"] is True
        # Calibration recorded the honest pre-verification probability (0.95 after retest / not circular raw_conf!)
        cal = db.get_calibration_stats()
        assert cal["sample_count"] == 2
    finally:
        db.close()


def test_red_team_level4_and_path_traversal_fixes() -> None:
    from kali_computer_use.permissions import classify_command, classify_write_path

    # Traversal into sensitive paths must escalate to Level 4
    assert classify_write_path("/tmp/../etc/shadow")[0] == 4
    assert classify_write_path("/home/kali/../../etc/passwd")[0] == 4
    assert classify_write_path("/home/kali/ok.txt")[0] == 3

    # Absolute-path rm, find -delete, sh -c rm, and non-allowlisted python3 -c must escalate to Level 4
    assert classify_command("/bin/rm -rf /tmp/x")[0] == 4
    assert classify_command("find /tmp -delete")[0] == 4
    assert classify_command('bash -c "rm -rf /tmp/x"')[0] == 4
    assert classify_command('python3 -c "httpd.shutdown()"')[0] == 4
