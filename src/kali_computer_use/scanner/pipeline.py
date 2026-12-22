"""Unified Zero-LLM Security Pipeline: Scan -> Parse -> Verify -> Infer -> PoC Bundle -> Drift."""

from __future__ import annotations

import hashlib
import shlex
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..evidence.poc_bundler import create_poc_bundle
from ..guest_bridge import GuestBridge
from ..intelligence.attack_graph import build_attack_graph
from ..intelligence.confidence import compute_confidence_score
from ..intelligence.drift import compute_drift
from ..intelligence.remediation import (
    check_outdated_versions,
    generate_defense_bundle,
    get_rule_metadata,
)
from ..parsers.curl_parser import parse_curl_response
from ..parsers.nmap_parser import parse_nmap_output
from ..parsers.robots_parser import parse_robots_txt
from ..security.scope_guard import ScopeGuard
from ..storage.security_db import SecurityDB
from ..verification.calibration import apply_temperature
from ..verification.proof_engine import (
    detect_soft_404,
    differential_verify,
    evaluate_evidence_gate,
    transition_state,
)
from .tools import SCANNER_REGISTRY, ScanContext


def _fp(target_url: str, category: str, detail_key: str) -> str:
    return hashlib.sha256(f"{target_url.rstrip('/').lower()}|{category}|{detail_key}".encode()).hexdigest()[:24]


class SecurityPipeline:
    """Runs structured scans, proof verification, statistical correlation, and PoC bundling."""

    def __init__(
        self,
        guest: GuestBridge,
        db: SecurityDB,
        scope: ScopeGuard,
        bundles_root: Path,
        screenshot_fn: Any | None = None,
    ) -> None:
        self.guest = guest
        self.db = db
        self.scope = scope
        self.bundles_root = Path(bundles_root)
        self.screenshot_fn = screenshot_fn

    @staticmethod
    def _is_unhealthy_http_status(code: int) -> bool:
        """Return True for transport failure (0), rate limiting (429), or server errors (5xx)."""
        return code == 0 or code == 429 or (500 <= code <= 599)

    def _original_baseline_status(self, target_id: str, path: str = "/") -> int | None:
        row = self.db.fetch_one(
            "SELECT status_mode FROM baseline_stats WHERE target_id=? AND path=?",
            (target_id, path),
        )
        if row and row["status_mode"] and int(row["status_mode"]) > 0:
            return int(row["status_mode"])
        return None

    def _inconclusive_result(
        self,
        finding: dict[str, Any],
        *,
        pre_conf: float,
        reason: str,
        notes: str,
        base_digest: str = "",
        probe_digest: str = "",
        ctrl_digest: str = "",
        status_triple: list[int] | None = None,
    ) -> dict[str, Any]:
        finding_id = finding["finding_id"]
        self.db.record_verification_run(
            finding_id,
            baseline_digest=base_digest,
            probe_digest=probe_digest,
            control_digest=ctrl_digest,
            diff_score=0.0,
            repro_ok=False,
            fresh_context=True,
            verdict="INCONCLUSIVE",
            notes=notes,
        )
        diff: dict[str, Any] = {"passed": None, "verdict": f"INCONCLUSIVE_{reason.upper()}", "diff_score": 0.0}
        if status_triple is not None:
            diff["status_triple"] = status_triple
        return {
            "finding_id": finding_id,
            "status": "INCONCLUSIVE",
            "reason": reason,
            "confidence_score": pre_conf,
            "confidence_breakdown": list(finding.get("confidence_breakdown") or []),
            "evidence_gate_ok": False,
            "missing_evidence": ["healthy_comparable_responses"],
            "differential": diff,
            "bundle": None,
        }

    def _assert_in_scope(self, target_url: str) -> None:
        chk = self.scope.check_target(target_url)
        if not chk.allowed:
            raise PermissionError(f"ScopeGuard blocked target '{target_url}': {chk.reason}")

    @staticmethod
    def _extract_curl_request(stderr: str) -> str:
        """Extract actual outgoing HTTP request lines from curl -v stderr."""
        req_lines: list[str] = []
        for raw_ln in (stderr or "").splitlines():
            ln = raw_ln.rstrip("\r")
            if ln.startswith("> "):
                req_lines.append(ln[2:])
            elif ln == ">":
                req_lines.append("")
        return "\r\n".join(req_lines).strip("\r\n") + ("\r\n\r\n" if req_lines else "")

    def _curl_fetch_with_request(self, url: str) -> tuple[dict[str, Any], str, str, float]:
        q_url = shlex.quote(url)
        t0 = time.perf_counter()
        res = self.guest.run_shell(f"curl -sSi -v --max-time 10 -- {q_url}", timeout_sec=18.0)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        parsed = parse_curl_response(res.stdout, elapsed_ms=elapsed_ms)
        raw_req = self._extract_curl_request(res.stderr)
        return parsed, res.stdout, raw_req, elapsed_ms

    def _curl_fetch(self, url: str) -> tuple[dict[str, Any], str, float]:
        parsed, raw_stdout, _raw_req, elapsed_ms = self._curl_fetch_with_request(url)
        return parsed, raw_stdout, elapsed_ms

    def run_parsed_scan(
        self,
        target_url: str,
        *,
        tools: list[str] | None = None,
        nikto_maxtime: int = 8,
    ) -> dict[str, Any]:
        self._assert_in_scope(target_url)
        parsed_url = urlparse(target_url if "://" in target_url else f"http://{target_url}")
        scheme = parsed_url.scheme or "http"
        host = parsed_url.hostname or "127.0.0.1"
        port = parsed_url.port or (443 if scheme == "https" else 80)
        base_url = f"{scheme}://{host}:{port}"

        selected = [t.lower() for t in (tools or ["nmap", "curl", "robots", "whatweb", "nikto"])]
        run_id = f"scan_{uuid.uuid4().hex[:10]}"

        st_scope = self.scope.status()
        eid = self.db.ensure_engagement(
            st_scope.get("engagement_id") or "default-lab",
            authorized_by=st_scope.get("authorized_by") or "",
            scope_sha256=st_scope.get("scope_sha256") or "",
        )
        tid = self.db.upsert_target(eid, base_url, host, port, scheme=scheme, ip=host)

        prev_findings = self.db.list_findings(target_id=tid)
        current_fps: set[str] = set()
        tool_summaries: dict[str, Any] = {}
        finding_ids: list[str] = []

        def _register(category: str, key: str, title: str, tool: str, repro: str, details: dict[str, Any], severity: str | None = None) -> str:
            meta = get_rule_metadata(category)
            fp_key = _fp(base_url, category, key)
            current_fps.add(fp_key)
            fid, _ = self.db.upsert_finding(
                target_id=tid,
                fingerprint_key=fp_key,
                category=category,
                title=title,
                severity=(severity or meta["severity"]).upper(),
                source_tool=tool,
                cwe=meta["cwe"],
                owasp=meta["owasp"],
                mitre=meta["mitre"],
                repro_command=repro,
                details=details,
            )
            if fid not in finding_ids:
                finding_ids.append(fid)
            return fid

        ctx = ScanContext(
            guest=self.guest,
            db=self.db,
            target_id=tid,
            run_id=run_id,
            base_url=base_url,
            host=host,
            port=port,
            nikto_maxtime=nikto_maxtime,
            register_finding=_register,
            curl_fetch=self._curl_fetch,
        )
        for tool_key in selected:
            scanner = SCANNER_REGISTRY.get(tool_key)
            if scanner is not None:
                out_key = scanner.tool_name if tool_key == "robots" else tool_key
                tool_summaries[out_key] = scanner.run(ctx)

        # 6. Compute confidence, attack graph & risk scores (Zero-LLM!)
        all_findings = self.db.list_findings(target_id=tid)
        for f in all_findings:
            conf, brk = compute_confidence_score(
                tool_count=len(f["tools_seen"]),
                repro_ok=(f["status"] in ("REPRODUCED", "VERIFIED")),
                evidence_gate_ok=(len(self.db.get_evidence_for_finding(f["finding_id"])) >= 3),
                counter_evidence_count=self.db.count_counter_evidence(f["finding_id"]),
            )
            f["confidence_score"] = conf
            f["confidence_breakdown"] = brk

        edges, risks = build_attack_graph(all_findings)
        self.db.replace_attack_edges(tid, edges)
        for f in all_findings:
            self.db.update_finding_state(
                f["finding_id"],
                status=f["status"],
                confidence_score=f["confidence_score"],
                breakdown=f["confidence_breakdown"],
                risk_score=risks.get(f["finding_id"], 0.0),
            )
            dr = generate_defense_bundle(f)
            self.db.upsert_defense_rule(f["finding_id"], **dr)

        drift = compute_drift(prev_findings, current_fps)
        return {
            "scan_run_id": run_id,
            "target_id": tid,
            "target_url": base_url,
            "tools": tool_summaries,
            "findings_count": len(finding_ids),
            "attack_edges_count": len(edges),
            "drift": drift,
            "summary": self.db.summary_stats(),
        }

    def _verify_nmap_finding(
        self,
        finding: dict[str, Any],
        *,
        pre_conf: float,
        capture_screenshot: bool = False,
        is_retest: bool = False,
    ) -> dict[str, Any]:
        """Re-verify an nmap finding from structured host/port fields (no URL required)."""
        finding_id = finding["finding_id"]
        details = finding.get("details") or {}
        host = str(details.get("host") or "").strip()
        port_raw = details.get("port")
        if not host or port_raw is None:
            row = self.db.fetch_one("SELECT host, port FROM targets WHERE target_id=?", (finding["target_id"],))
            if row:
                host = host or str(row["host"] or "").strip()
                if port_raw is None:
                    port_raw = row["port"]
        if not host or port_raw is None:
            raise ValueError(f"Missing structured host/port for nmap finding {finding_id}")
        port = int(port_raw)
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid port {port} for nmap finding {finding_id}")

        target_spec = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        self._assert_in_scope(target_spec)

        nmap_cmd = f"nmap -sV -p {port} --open -oX - {shlex.quote(host)}"
        r_nm = self.guest.run_shell(nmap_cmd, timeout_sec=35.0)
        nm = parse_nmap_output(r_nm.stdout)

        if r_nm.returncode != 0 or not nm.get("hosts"):
            self.db.record_verification_run(
                finding_id,
                baseline_digest="",
                probe_digest=hashlib.sha256((r_nm.stdout or "").encode("utf-8", errors="replace")).hexdigest(),
                control_digest="",
                diff_score=0.0,
                repro_ok=False,
                fresh_context=True,
                verdict="INCONCLUSIVE",
                notes=f"nmap_unreachable (rc={r_nm.returncode})",
            )
            return {
                "finding_id": finding_id,
                "status": "INCONCLUSIVE",
                "reason": "target_unreachable",
                "confidence_score": pre_conf,
                "confidence_breakdown": list(finding.get("confidence_breakdown") or []),
                "evidence_gate_ok": False,
                "missing_evidence": ["target_response"],
                "differential": {"passed": None, "verdict": "INCONCLUSIVE_UNREACHABLE", "diff_score": 0.0},
                "bundle": None,
            }

        expected_product = str(details.get("product", "")).strip().lower()
        open_banners: list[str] = []
        matched_outdated = False
        for h in nm.get("hosts", []):
            for p in h.get("ports", []):
                if p.get("state") == "open" and int(p.get("port", -1)) == port:
                    banner = f"{p.get('product', '')} {p.get('version', '')}".strip()
                    open_banners.append(banner)
                    hits = check_outdated_versions(banner)
                    if expected_product:
                        if any(hit["product"].lower() == expected_product for hit in hits):
                            matched_outdated = True
                    elif hits:
                        matched_outdated = True

        deterministic_proof = matched_outdated
        repro_ok = matched_outdated
        diff = {
            "passed": deterministic_proof,
            "verdict": "VERIFIED_NMAP_BANNER" if deterministic_proof else "REFUTED_NMAP_BANNER_CHANGED",
            "diff_score": 1.0 if deterministic_proof else 0.0,
            "open_banners": open_banners,
            "host": host,
            "port": port,
        }

        shot_bytes = None
        shot_ext = "png"
        if capture_screenshot and self.screenshot_fn:
            try:
                shot = self.screenshot_fn()
                shot_bytes = shot.image_bytes
                shot_ext = shot.fmt
            except Exception:
                shot_bytes = None

        if not is_retest and not repro_ok and not deterministic_proof:
            self.db.record_counter_evidence(finding_id, "replay_failed", diff["verdict"])

        chain_pre = self.db.verify_evidence_chain()
        gate_ok, missing = evaluate_evidence_gate(
            has_request=bool(nmap_cmd),
            has_response=bool(r_nm.stdout),
            has_repro_command=bool(finding.get("repro_command") or nmap_cmd),
            has_sha256_chain=bool(chain_pre["integrity_ok"]),
        )
        new_status = transition_state(
            tool_count=len(finding["tools_seen"]),
            repro_ok=repro_ok,
            diff_passed=bool(deterministic_proof),
            evidence_gate_ok=gate_ok,
            deterministic_proof=deterministic_proof,
            counter_evidence_count=self.db.count_counter_evidence(finding_id),
        )
        raw_conf, brk = compute_confidence_score(
            tool_count=len(finding["tools_seen"]),
            repro_ok=repro_ok,
            deterministic_proof=deterministic_proof,
            diff_score=diff["diff_score"],
            evidence_gate_ok=gate_ok,
            counter_evidence_count=self.db.count_counter_evidence(finding_id),
        )
        cal = self.db.get_calibration_stats()
        conf = apply_temperature(raw_conf, cal["temperature"])
        if cal["temperature"] != 1.0:
            brk.append(f"calibrated_temp={cal['temperature']} (raw={raw_conf:.2f} -> {conf:.2f})")

        finding["status"] = new_status
        finding["confidence_score"] = conf
        finding["confidence_breakdown"] = brk
        bundle = create_poc_bundle(
            self.db, self.bundles_root, finding,
            raw_request=nmap_cmd, raw_response=r_nm.stdout,
            negative_control=diff, screenshot_bytes=shot_bytes, screenshot_ext=shot_ext,
            keys_dir=self.bundles_root.parent / "keys",
        )
        chain_post = self.db.verify_evidence_chain()
        if not chain_post["integrity_ok"] and new_status == "VERIFIED":
            gate_ok = False
            if "evidence_sha256_chain" not in missing:
                missing.append("evidence_sha256_chain")
            new_status = "REPRODUCED"
            finding["status"] = new_status

        if not is_retest and new_status in ("VERIFIED", "REFUTED"):
            self.db.record_calibration_outcome(
                finding_id,
                predicted_prob=pre_conf,
                actual_outcome=1 if new_status == "VERIFIED" else 0,
                source="verifier",
            )

        self.db.update_finding_state(finding_id, status=new_status, confidence_score=conf, breakdown=brk)
        self.db.record_verification_run(
            finding_id,
            baseline_digest="",
            probe_digest=hashlib.sha256(r_nm.stdout.encode("utf-8", errors="replace")).hexdigest(),
            control_digest="",
            diff_score=diff["diff_score"],
            repro_ok=repro_ok,
            fresh_context=True,
            verdict=new_status,
            notes=diff["verdict"],
        )
        return {
            "finding_id": finding_id,
            "status": new_status,
            "confidence_score": conf,
            "confidence_breakdown": brk,
            "evidence_gate_ok": gate_ok,
            "missing_evidence": missing,
            "differential": diff,
            "bundle": bundle,
        }

    def verify_finding(
        self,
        finding_id: str,
        *,
        capture_screenshot: bool = False,
        is_retest: bool = False,
    ) -> dict[str, Any]:
        """Fresh-context replay + negative control + evidence gate + Ed25519 signed PoC Bundle."""
        finding = self.db.get_finding(finding_id)
        if not finding:
            raise ValueError(f"Finding not found: {finding_id}")

        # Capture pre-verification confidence BEFORE running replay (prevents circular Brier leakage)
        pre_conf = float(finding.get("confidence_score", 0.35))

        repro = finding["repro_command"]
        cat = finding["category"]
        url_guess = ""
        for tok in repro.split():
            if tok.startswith(("http://", "https://")):
                url_guess = tok
                break
        if not url_guess:
            tools_seen = [str(t).lower() for t in (finding.get("tools_seen") or [])]
            is_nmap = "nmap" in tools_seen or repro.strip().lower().startswith("nmap")
            if is_nmap:
                return self._verify_nmap_finding(
                    finding,
                    pre_conf=pre_conf,
                    capture_screenshot=capture_screenshot,
                    is_retest=is_retest,
                )
            raise ValueError(f"No HTTP URL found in repro_command for {finding_id}")
        self._assert_in_scope(url_guess)

        # Fresh independent execution
        parsed_url = urlparse(url_guess)
        base_url = f"{parsed_url.scheme}://{parsed_url.hostname}:{parsed_url.port or (443 if parsed_url.scheme == 'https' else 80)}"
        probe_p, raw_probe, raw_req, _ = self._curl_fetch_with_request(url_guess)
        base_p, _, _ = self._curl_fetch(f"{base_url}/")
        ctrl_p, _, _ = self._curl_fetch(f"{base_url}/kcu_ctrl_{uuid.uuid4().hex[:8]}")

        triple = [base_p["status_code"], probe_p["status_code"], ctrl_p["status_code"]]
        bad_roles = [
            f"{role}={code}"
            for role, code in (("probe", probe_p["status_code"]), ("baseline", base_p["status_code"]), ("control", ctrl_p["status_code"]))
            if self._is_unhealthy_http_status(code)
        ]
        if bad_roles:
            return self._inconclusive_result(
                finding,
                pre_conf=pre_conf,
                reason="unhealthy_http_status",
                notes=f"unhealthy status ({', '.join(bad_roles)})",
                base_digest=base_p["normalized_body_sha256"],
                probe_digest=probe_p["normalized_body_sha256"],
                ctrl_digest=ctrl_p["normalized_body_sha256"],
                status_triple=triple,
            )

        probe_path = parsed_url.path or "/"
        original = self._original_baseline_status(finding["target_id"], probe_path)
        if original is None and probe_path != "/":
            original = self._original_baseline_status(finding["target_id"], "/")
        current = (probe_p["status_code"], base_p["status_code"])
        if (
            original is None
            or self._is_unhealthy_http_status(original)
            or any(s // 100 != original // 100 for s in current)
        ):
            return self._inconclusive_result(
                finding,
                pre_conf=pre_conf,
                reason="no comparable baseline",
                notes=f"original={original}, current={current}",
                base_digest=base_p["normalized_body_sha256"],
                probe_digest=probe_p["normalized_body_sha256"],
                ctrl_digest=ctrl_p["normalized_body_sha256"],
                status_triple=triple,
            )

        deterministic_proof = False
        repro_ok = False
        details = finding.get("details") or {}
        if is_retest and cat == "cookie_missing_flags":
            name = str(details.get("name", "")).strip()
            seen = [c for c in probe_p["cookies"] if c["name"] == name] if name else list(probe_p["cookies"])
            if not seen:
                return self._inconclusive_result(
                    finding,
                    pre_conf=pre_conf,
                    reason="cookie not observed",
                    notes=f"cookie '{name}' absent from response" if name else "no cookies observed in response",
                    base_digest=base_p["normalized_body_sha256"],
                    probe_digest=probe_p["normalized_body_sha256"],
                    ctrl_digest=ctrl_p["normalized_body_sha256"],
                    status_triple=triple,
                )
        if cat == "cookie_missing_flags":
            target_ck = str(details.get("name", "")).strip()
            if target_ck:
                deterministic_proof = any(c["name"] == target_ck for c in probe_p["insecure_cookies"])
            else:
                deterministic_proof = bool(probe_p["insecure_cookies"])
            repro_ok = deterministic_proof
        elif cat == "missing_security_headers":
            deterministic_proof = bool(probe_p["missing_security_headers"])
            repro_ok = deterministic_proof
        elif cat == "version_disclosure":
            target_hdr = str(details.get("header", "")).strip().lower()
            if target_hdr:
                deterministic_proof = target_hdr in probe_p["exposed_tech_headers"]
            else:
                deterministic_proof = bool(probe_p["exposed_tech_headers"])
            repro_ok = deterministic_proof
        elif cat == "robots_sensitive_paths":
            rb = parse_robots_txt(raw_probe)
            deterministic_proof = bool(rb["interesting_paths"])
            repro_ok = deterministic_proof
        elif cat == "outdated_software":
            det_ver = details.get("product", "")
            banners = " ".join(v for vals in probe_p["exposed_tech_headers"].values() for v in vals)
            hits = check_outdated_versions(banners)
            deterministic_proof = any(h["product"] == det_ver for h in hits)
            repro_ok = deterministic_proof
        elif cat == "admin_unauthenticated_access":
            repro_ok = probe_p["status_code"] == 200 and not detect_soft_404([ctrl_p], probe_p)
            deterministic_proof = False
        else:
            repro_ok = probe_p["status_code"] > 0

        diff = differential_verify(
            baseline_status=base_p["status_code"],
            baseline_body=base_p["body_preview"],
            probe_status=probe_p["status_code"],
            probe_body=probe_p["body_preview"],
            control_status=ctrl_p["status_code"],
            control_body=ctrl_p["body_preview"],
        )

        shot_bytes = None
        shot_ext = "png"
        if capture_screenshot and self.screenshot_fn:
            try:
                shot = self.screenshot_fn()
                shot_bytes = shot.image_bytes
                shot_ext = shot.fmt
            except Exception:
                shot_bytes = None

        # Only penalize counter_evidence on initial verification, NOT on post-patch retests
        if not is_retest and not repro_ok and not deterministic_proof:
            self.db.record_counter_evidence(finding_id, "replay_failed", diff["verdict"])

        chain_pre = self.db.verify_evidence_chain()
        gate_ok, missing = evaluate_evidence_gate(
            has_request=bool(raw_req),
            has_response=bool(raw_probe),
            has_repro_command=bool(repro),
            has_sha256_chain=bool(chain_pre["integrity_ok"]),
        )

        # Compute final state FIRST so signed finding.json always matches SQLite
        new_status = transition_state(
            tool_count=len(finding["tools_seen"]),
            repro_ok=repro_ok,
            diff_passed=True if deterministic_proof else diff["passed"],
            evidence_gate_ok=gate_ok,
            deterministic_proof=deterministic_proof,
            counter_evidence_count=self.db.count_counter_evidence(finding_id),
        )
        raw_conf, brk = compute_confidence_score(
            tool_count=len(finding["tools_seen"]),
            repro_ok=repro_ok,
            deterministic_proof=deterministic_proof,
            diff_score=diff["diff_score"],
            evidence_gate_ok=gate_ok,
            counter_evidence_count=self.db.count_counter_evidence(finding_id),
        )
        cal = self.db.get_calibration_stats()
        conf = apply_temperature(raw_conf, cal["temperature"])
        if cal["temperature"] != 1.0:
            brk.append(f"calibrated_temp={cal['temperature']} (raw={raw_conf:.2f} -> {conf:.2f})")

        finding["status"] = new_status
        finding["confidence_score"] = conf
        finding["confidence_breakdown"] = brk
        bundle = create_poc_bundle(
            self.db, self.bundles_root, finding,
            raw_request=raw_req, raw_response=raw_probe,
            negative_control=diff, screenshot_bytes=shot_bytes, screenshot_ext=shot_ext,
            keys_dir=self.bundles_root.parent / "keys",
        )
        chain_post = self.db.verify_evidence_chain()
        if not chain_post["integrity_ok"] and new_status == "VERIFIED":
            gate_ok = False
            if "evidence_sha256_chain" not in missing:
                missing.append("evidence_sha256_chain")
            new_status = "REPRODUCED"
            finding["status"] = new_status

        # Record honest pre-verification probability only for initial verification (not post-patch retest)
        if not is_retest and new_status in ("VERIFIED", "REFUTED"):
            self.db.record_calibration_outcome(
                finding_id,
                predicted_prob=pre_conf,
                actual_outcome=1 if new_status == "VERIFIED" else 0,
                source="verifier",
            )

        self.db.update_finding_state(finding_id, status=new_status, confidence_score=conf, breakdown=brk)
        self.db.record_verification_run(
            finding_id,
            baseline_digest=base_p["normalized_body_sha256"],
            probe_digest=probe_p["normalized_body_sha256"],
            control_digest=ctrl_p["normalized_body_sha256"],
            diff_score=diff["diff_score"],
            repro_ok=repro_ok,
            fresh_context=True,
            verdict=new_status,
            notes=diff["verdict"],
        )
        return {
            "finding_id": finding_id,
            "status": new_status,
            "confidence_score": conf,
            "confidence_breakdown": brk,
            "evidence_gate_ok": gate_ok,
            "missing_evidence": missing,
            "differential": diff,
            "bundle": bundle,
        }

    def retest_finding(self, finding_id: str) -> dict[str, Any]:
        """Closed-loop fix verification: marks REMEDIATED if PoC no longer reproduces."""
        res = self.verify_finding(finding_id, capture_screenshot=False, is_retest=True)
        prev = self.db.get_finding(finding_id)
        if prev and res["status"] == "REFUTED":
            self.db.update_finding_state(
                finding_id, status="REMEDIATED",
                confidence_score=0.95, breakdown=["+retest_passed: vulnerability no longer reproduces"],
                risk_score=0.0,
            )
            res["status"] = "REMEDIATED"
            res["fixed"] = True
        else:
            res["fixed"] = False
        return res
