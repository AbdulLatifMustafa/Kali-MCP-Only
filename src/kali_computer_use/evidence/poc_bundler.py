"""Auto PoC Evidence Bundler: creates tamper-evident folders with SHA-256 chain & defense rules."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import redact_secrets
from ..security.redactor import deep_redact_text
from ..storage.security_db import SecurityDB
from .signer import sign_manifest


def _write_and_chain(
    db: SecurityDB,
    finding_id: str,
    bundle_dir: Path,
    filename: str,
    kind: str,
    content: str | bytes,
) -> dict[str, Any]:
    path = bundle_dir / filename
    data = content if isinstance(content, bytes) else content.encode("utf-8", errors="replace")
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    return db.append_evidence(finding_id, kind=kind, sha256=digest, file_path=str(path))


def create_poc_bundle(
    db: SecurityDB,
    bundles_root: Path,
    finding: dict[str, Any],
    *,
    raw_request: str,
    raw_response: str,
    negative_control: dict[str, Any] | None = None,
    screenshot_bytes: bytes | None = None,
    screenshot_ext: str = "png",
    keys_dir: Path | None = None,
) -> dict[str, Any]:
    fid = finding["finding_id"]
    run_stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    bdir = Path(bundles_root) / fid / run_stamp
    bdir.mkdir(parents=True, exist_ok=True)

    from ..intelligence.remediation import generate_defense_bundle

    defense = generate_defense_bundle(finding)
    db.upsert_defense_rule(
        fid,
        sigma_yaml=defense["sigma_yaml"],
        suricata_rule=defense["suricata_rule"],
        hardening_snippet=defense["hardening_snippet"],
        retest_command=defense["retest_command"],
    )

    chain_links: list[dict[str, Any]] = []
    chain_links.append(_write_and_chain(db, fid, bdir, "finding.json", "finding", json.dumps(finding, indent=2, ensure_ascii=False)))
    chain_links.append(_write_and_chain(db, fid, bdir, "request.txt", "request", deep_redact_text(str(redact_secrets(raw_request)))))
    chain_links.append(_write_and_chain(db, fid, bdir, "response.txt", "response", deep_redact_text(str(redact_secrets(raw_response)))))
    chain_links.append(_write_and_chain(db, fid, bdir, "repro.sh", "command", f"#!/usr/bin/env bash\nset -euo pipefail\n{finding.get('repro_command', '')}\n"))
    chain_links.append(_write_and_chain(db, fid, bdir, "defense_sigma.yml", "defense_rule", defense["sigma_yaml"]))
    chain_links.append(_write_and_chain(db, fid, bdir, "defense_suricata.rules", "defense_rule", defense["suricata_rule"] + "\n"))
    chain_links.append(_write_and_chain(db, fid, bdir, "hardening_patch.txt", "defense_rule", defense["hardening_snippet"] + "\n"))

    if negative_control is not None:
        chain_links.append(_write_and_chain(db, fid, bdir, "negative_control.json", "verification", json.dumps(negative_control, indent=2, ensure_ascii=False)))
    if screenshot_bytes:
        chain_links.append(_write_and_chain(db, fid, bdir, f"proof.{screenshot_ext}", "screenshot", screenshot_bytes))

    proof_manifest = {
        "finding_id": fid,
        "title": finding["title"],
        "status": finding["status"],
        "chain_links": chain_links,
    }
    (bdir / "PROOF_CHAIN.json").write_text(json.dumps(proof_manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    sig_info: dict[str, Any] | None = None
    if keys_dir is not None:
        sig_info = sign_manifest(proof_manifest, keys_dir)
        (bdir / "signature.json").write_text(json.dumps(sig_info, indent=2, ensure_ascii=False), encoding="utf-8")

    return {
        "bundle_dir": str(bdir),
        "artifacts_count": len(chain_links),
        "proof_chain_file": str(bdir / "PROOF_CHAIN.json"),
        "signature_file": str(bdir / "signature.json") if sig_info else None,
        "signed_ed25519": bool(sig_info),
        "public_key_fingerprint": sig_info["public_key_fingerprint"] if sig_info else None,
        "defense_rule_generated": True,
    }
