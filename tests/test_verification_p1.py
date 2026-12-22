"""P1 verification correctness regression tests."""

from __future__ import annotations

import json
from pathlib import Path

from kali_computer_use.guest_bridge import GuestExecResult
from kali_computer_use.scanner.pipeline import SecurityPipeline
from kali_computer_use.security.scope_guard import ScopeGuard
from kali_computer_use.storage.security_db import SecurityDB


def _make_scope(tmp_path: Path) -> ScopeGuard:
    sp = tmp_path / "scope.json"
    sp.write_text(json.dumps({
        "enabled": True,
        "allowed_cidrs": ["127.0.0.1/32"],
        "allowed_domains": ["localhost"],
        "allowed_ports": [80, 8080],
    }), encoding="utf-8")
    return ScopeGuard(sp)


def test_unreachable_target_returns_inconclusive_and_preserves_state(tmp_path: Path, fake_guest) -> None:
    db = SecurityDB(tmp_path / "sec.db")
    sg = _make_scope(tmp_path)
    pipe = SecurityPipeline(fake_guest, db, sg, tmp_path / "poc")

    try:
        eid = db.ensure_engagement("e1")
        tid = db.upsert_target(eid, "http://127.0.0.1:8080", "127.0.0.1", 8080)

        fid_cookie, _ = db.upsert_finding(
            target_id=tid, fingerprint_key="fp_ck", category="cookie_missing_flags",
            title="Cookie 'SID' missing flags", severity="MEDIUM", source_tool="curl",
            repro_command="curl -sSi http://127.0.0.1:8080/",
            details={"name": "SID"},
        )
        fid_hdr, _ = db.upsert_finding(
            target_id=tid, fingerprint_key="fp_hdr", category="missing_security_headers",
            title="Missing security headers", severity="LOW", source_tool="curl",
            repro_command="curl -sSi http://127.0.0.1:8080/",
            details={"missing": ["content-security-policy"]},
        )
        db.update_finding_state(fid_cookie, status="VERIFIED", confidence_score=0.91, breakdown=["prior"])
        db.update_finding_state(fid_hdr, status="VERIFIED", confidence_score=0.88, breakdown=["prior"])

        # Simulate unreachable target (curl returns rc=7, empty stdout -> status_code 0)
        fake_guest.run_shell = lambda cmd, **kw: GuestExecResult(7, "", "curl: (7) Failed to connect")

        for fid, expected_conf in ((fid_cookie, 0.91), (fid_hdr, 0.88)):
            ver = pipe.verify_finding(fid)
            assert ver["status"] == "INCONCLUSIVE", f"Expected INCONCLUSIVE for {fid}, got {ver['status']}"
            stored = db.get_finding(fid)
            assert stored["status"] == "VERIFIED", f"Stored state was mutated to {stored['status']}"
            assert stored["confidence_score"] == expected_conf
            assert db.count_counter_evidence(fid) == 0

            ret = pipe.retest_finding(fid)
            assert ret["status"] == "INCONCLUSIVE"
            assert ret["fixed"] is False
            stored_after = db.get_finding(fid)
            assert stored_after["status"] == "VERIFIED"
    finally:
        db.close()
