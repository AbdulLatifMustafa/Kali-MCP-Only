"""Tests for v2.3 deep upgrades (zero new MCP tool bloat — stays strictly 58 tools):
1. ScopeGuard anti-evasion (hex, decimal, octal, URL-encoded, base64 IPs) + netns wrapper.
2. Deep pre-output secret redactor (JWT, Bearer, Cookie, AWS key, query tokens).
3. Ed25519 asymmetric digital signing & tamper detection on PROOF_CHAIN.json.
4. Brier Score, ECE & Temperature Scaling self-calibration in SecurityDB.
5. Modern web verification oracles (Auth/IDOR matrix, local OOB nonce, headless cookie script).
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from kali_computer_use.evidence.poc_bundler import create_poc_bundle
from kali_computer_use.evidence.signer import sign_manifest, verify_manifest_signature
from kali_computer_use.security.redactor import deep_redact, deep_redact_text
from kali_computer_use.security.scope_guard import ScopeGuard
from kali_computer_use.storage.security_db import SecurityDB
from kali_computer_use.verification.calibration import (
    apply_temperature,
    compute_brier_score,
    compute_ece,
    fit_temperature,
)
from kali_computer_use.verification.oracles import (
    build_headless_cookie_oracle_script,
    evaluate_auth_idor_matrix,
    make_oob_nonce,
    verify_oob_hits,
)


def test_scope_guard_blocks_obfuscated_ips_and_generates_netns(tmp_path: Path) -> None:
    sp = tmp_path / "scope.json"
    sp.write_text(json.dumps({
        "enabled": True,
        "allowed_cidrs": ["127.0.0.1/32"],
        "allowed_domains": ["localhost"],
        "allowed_ports": [80, 8080],
    }), encoding="utf-8")
    sg = ScopeGuard(sp)

    # Hex IPv4 (8.8.8.8)
    assert sg.check_command("curl http://0x08080808/").allowed is False
    # Decimal IPv4 (134744072 == 8.8.8.8)
    assert sg.check_command("curl http://134744072/").allowed is False
    # Octal IPv4 (010.010.010.010 == 8.8.8.8)
    assert sg.check_command("nmap 010.010.010.010").allowed is False
    # Base64 inline payload containing 8.8.8.8
    b64 = base64.b64encode(b"http://8.8.8.8/admin").decode()
    assert sg.check_command(f"python3 -c 'import base64; print(\"{b64}\")'").allowed is False
    # URL-encoded
    assert sg.check_command("curl http://%38.%38.%38.%38/").allowed is False
    # Localhost still allowed
    assert sg.check_command("curl http://127.0.0.1:8080/").allowed is True

    ns = sg.render_namespace_wrapper("lab_ns")
    assert "ip netns add" in ns and "table inet kcu_scope" in ns


def test_deep_secret_redactor_scrubs_tokens_and_cookies() -> None:
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123sig"
    fake_aws = "AKIA" + "1234567890ABCDEF"
    raw = (
        f"Authorization: Bearer topsecret99\n"
        f"Set-Cookie: LABSESSID=demo98765; HttpOnly\n"
        f"X-API-Key: key_abcdef\n"
        f"Token={jwt}\n"
        f"GET /cb?access_token=mysecret&ok=1\n"
        f"AWS={fake_aws}\n"
    )
    scrubbed = deep_redact_text(raw)
    for leak in ("topsecret99", "demo98765", "key_abcdef", jwt, "mysecret", fake_aws):
        assert leak not in scrubbed, f"Secret leaked: {leak}"
    assert "ok=1" in scrubbed
    d = deep_redact({"user": "alice", "api_key": "xyz", "nested": {"note": f"jwt={jwt}"}})
    assert d["user"] == "alice" and d["api_key"] == "***REDACTED***" and jwt not in d["nested"]["note"]


def test_ed25519_signing_and_tamper_detection(tmp_path: Path) -> None:
    keys_dir = tmp_path / "keys"
    manifest = {"finding_id": "fnd_1", "status": "VERIFIED", "chain_links": [{"sha256": "aaa"}]}
    env = sign_manifest(manifest, keys_dir)
    assert env["algorithm"] == "Ed25519"
    assert verify_manifest_signature(manifest, env, keys_dir)[0] is True

    # 1-field tamper invalidates Ed25519 signature immediately
    tampered = dict(manifest, status="REFUTED")
    ok, reason = verify_manifest_signature(tampered, env, keys_dir)
    assert ok is False and reason in ("payload_sha256_mismatch", "invalid_ed25519_signature")

    # End-to-end PoC bundle writes signature.json
    db = SecurityDB(tmp_path / "sec.db")
    try:
        eid = db.ensure_engagement("e1")
        tid = db.upsert_target(eid, "http://127.0.0.1:8080", "127.0.0.1", 8080)
        fid, _ = db.upsert_finding(
            target_id=tid, fingerprint_key="k1", category="cookie_missing_flags",
            title="Weak cookie", severity="MEDIUM", source_tool="curl",
            repro_command="curl -sSi http://127.0.0.1:8080/",
        )
        bundle = create_poc_bundle(
            db, tmp_path / "poc", db.get_finding(fid),
            raw_request="GET / HTTP/1.1\r\nAuthorization: Bearer realtoken123\r\n\r\n",
            raw_response="HTTP/1.1 200 OK\r\nSet-Cookie: SID=secretvalue99; path=/\r\n\r\n",
            keys_dir=keys_dir,
        )
        assert bundle["signed_ed25519"] is True
        assert Path(bundle["signature_file"]).is_file()
        assert "realtoken123" not in (Path(bundle["bundle_dir"]) / "request.txt").read_text(encoding="utf-8")
        assert "secretvalue99" not in (Path(bundle["bundle_dir"]) / "response.txt").read_text(encoding="utf-8")
    finally:
        db.close()


def test_brier_calibration_and_db_integration(tmp_path: Path) -> None:
    preds = [(0.9, 1), (0.8, 1), (0.2, 0), (0.1, 0), (0.95, 1), (0.7, 0)]
    brier = compute_brier_score(preds)
    assert brier is not None and 0.0 <= brier < 0.2
    ece = compute_ece(preds, bins=5)
    assert ece["ece"] is not None and ece["sample_count"] == 6
    temp = fit_temperature(preds)
    assert 0.4 <= temp <= 3.0
    assert 0.0 < apply_temperature(0.9, temp) < 1.0

    db = SecurityDB(tmp_path / "cal.db")
    try:
        for p, y in preds:
            db.record_calibration_outcome("fnd_x", p, y)
        st = db.get_calibration_stats()
        assert st["sample_count"] == 6 and st["brier_score"] == brier
    finally:
        db.close()


def test_modern_web_verification_oracles() -> None:
    # IDOR detected when User B sees same data as Owner while Unauth gets 403
    idor = evaluate_auth_idor_matrix(
        owner_status=200, owner_body="account profile alice balance 5000 email alice@lab",
        other_user_status=200, other_user_body="account profile alice balance 5000 email alice@lab",
        unauth_status=403, unauth_body="forbidden please login first",
    )
    assert idor["vulnerable"] is True and idor["verdict"] == "VERIFIED_IDOR_BOLA"

    # Properly protected resource
    safe = evaluate_auth_idor_matrix(
        owner_status=200, owner_body="account profile alice balance 5000 email alice@lab",
        other_user_status=403, other_user_body="forbidden access denied",
        unauth_status=401, unauth_body="unauthorized login required",
    )
    assert safe["vulnerable"] is False and safe["verdict"] == "NOT_REPRODUCED_ACCESS_CONTROLLED"

    # OOB nonce oracle
    n = make_oob_nonce()
    assert verify_oob_hits(n["marker"], [f"/other", n["local_path"]])["confirmed"] is True
    assert verify_oob_hits(n["marker"], ["/unrelated"])["confirmed"] is False

    # Headless browser cookie oracle snippet compiles cleanly
    script = build_headless_cookie_oracle_script("http://127.0.0.1:8080/")
    compile(script, "<cookie_oracle>", "exec")
