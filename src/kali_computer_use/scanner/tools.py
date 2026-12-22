"""Per-tool structured scanner classes used by SecurityPipeline.run_parsed_scan."""

from __future__ import annotations

import shlex
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..guest_bridge import GuestBridge
from ..intelligence.remediation import check_outdated_versions
from ..parsers.nikto_parser import parse_nikto_output
from ..parsers.nmap_parser import parse_nmap_output
from ..parsers.robots_parser import parse_robots_txt
from ..parsers.whatweb_parser import parse_whatweb_output
from ..storage.security_db import SecurityDB
from ..verification.proof_engine import compute_timing_stats, detect_soft_404


@dataclass
class ScanContext:
    guest: GuestBridge
    db: SecurityDB
    target_id: str
    run_id: str
    base_url: str
    host: str
    port: int
    nikto_maxtime: int
    register_finding: Callable[..., str]
    curl_fetch: Callable[[str], tuple[dict[str, Any], str, float]]
    random_404_samples: list[dict[str, Any]] = field(default_factory=list)


class BaseToolScanner(ABC):
    """Abstract base class for one structured security scan tool."""

    tool_name: str = ""

    @abstractmethod
    def run(self, ctx: ScanContext) -> dict[str, Any]:
        """Execute this tool, store its observation/findings, and return its summary."""


class NmapScanner(BaseToolScanner):
    tool_name = "nmap"

    def run(self, ctx: ScanContext) -> dict[str, Any]:
        r_nm = ctx.guest.run_shell(f"nmap -sV -p {ctx.port} --open -oX - {shlex.quote(ctx.host)}", timeout_sec=35.0)
        nm = parse_nmap_output(r_nm.stdout)
        ctx.db.record_observation(ctx.target_id, ctx.run_id, "nmap", nm, r_nm.stdout, tool_version=nm.get("scanner_version", ""))
        for h in nm["hosts"]:
            for p in h["ports"]:
                if p["state"] == "open":
                    banner = f"{p['product']} {p['version']}".strip()
                    for adv in check_outdated_versions(banner):
                        details_nm = {**adv, "host": ctx.host, "port": int(p["port"])}
                        ctx.register_finding(
                            "outdated_software",
                            f"{adv['product']}_{adv['detected_version']}",
                            f"Outdated {adv['product']} ({adv['detected_version']} < {adv['recommended_min']})",
                            "nmap",
                            f"nmap -sV -p {int(p['port'])} --open {ctx.host}",
                            details_nm,
                        )
        return {"open_ports_total": nm["open_ports_total"], "hosts": nm["hosts"]}


class CurlScanner(BaseToolScanner):
    tool_name = "curl"

    def run(self, ctx: ScanContext) -> dict[str, Any]:
        curl_p, raw_c, elapsed_c = ctx.curl_fetch(f"{ctx.base_url}/")
        ctx.db.record_observation(ctx.target_id, ctx.run_id, "curl", curl_p, raw_c)

        # Store timing baseline (3 quick samples)
        t_samples = [elapsed_c]
        for _ in range(2):
            _, _, el = ctx.curl_fetch(f"{ctx.base_url}/")
            t_samples.append(el)
        ts = compute_timing_stats(t_samples)
        ctx.db.upsert_baseline_stat(
            ctx.target_id, "/", sample_count=ts["count"], median_ms=ts["median_ms"],
            mad_ms=ts["mad_ms"], mean_ms=ts["mean_ms"], stddev_ms=ts["stddev_ms"],
            status_mode=curl_p["status_code"], norm_body_sha256=curl_p["normalized_body_sha256"],
        )

        # Soft-404 random probes
        for _ in range(2):
            rnd_p, _, _ = ctx.curl_fetch(f"{ctx.base_url}/kcu_nonexistent_{uuid.uuid4().hex[:8]}")
            ctx.random_404_samples.append(rnd_p)

        # Register deterministic findings from HTTP response
        for ck in curl_p["insecure_cookies"]:
            ctx.register_finding(
                "cookie_missing_flags", ck["name"],
                f"Cookie '{ck['name']}' missing HttpOnly/Secure/SameSite flags",
                "curl", f"curl -sSi {ctx.base_url}/", ck,
            )
        if curl_p["missing_security_headers"]:
            ctx.register_finding(
                "missing_security_headers", ",".join(sorted(curl_p["missing_security_headers"])),
                f"Missing {len(curl_p['missing_security_headers'])} HTTP security headers",
                "curl", f"curl -sSi {ctx.base_url}/", {"missing": curl_p["missing_security_headers"]},
            )
        for hk, vals in curl_p["exposed_tech_headers"].items():
            val_str = "; ".join(vals)
            ctx.register_finding(
                "version_disclosure", hk,
                f"Technology header exposed: {hk}: {val_str}",
                "curl", f"curl -sI {ctx.base_url}/", {"header": hk, "values": vals},
            )
            for adv in check_outdated_versions(val_str):
                ctx.register_finding(
                    "outdated_software",
                    f"{adv['product']}_{adv['detected_version']}",
                    f"Outdated {adv['product']} ({adv['detected_version']} < {adv['recommended_min']})",
                    "curl", f"curl -sI {ctx.base_url}/", adv,
                )

        return {
            "status_code": curl_p["status_code"],
            "missing_security_headers": curl_p["missing_security_headers"],
            "insecure_cookies": curl_p["insecure_cookies"],
            "exposed_tech_headers": curl_p["exposed_tech_headers"],
            "body_entropy": curl_p["body_entropy"],
        }


class RobotsScanner(BaseToolScanner):
    tool_name = "robots_txt"

    def run(self, ctx: ScanContext) -> dict[str, Any]:
        r_rb = ctx.guest.run_shell(f"curl -s --max-time 8 {shlex.quote(ctx.base_url + '/robots.txt')}", timeout_sec=12.0)
        rb = parse_robots_txt(r_rb.stdout)
        ctx.db.record_observation(ctx.target_id, ctx.run_id, "robots_txt", rb, r_rb.stdout)
        if rb["interesting_paths"]:
            ctx.register_finding(
                "robots_sensitive_paths", ",".join(sorted(rb["interesting_paths"])),
                f"Sensitive paths disclosed in robots.txt: {', '.join(rb['interesting_paths'][:5])}",
                "robots_txt", f"curl -s {ctx.base_url}/robots.txt", {"paths": rb["interesting_paths"]},
            )
            for path in rb["interesting_paths"][:3]:
                ap, _, el_ap = ctx.curl_fetch(f"{ctx.base_url}{path}")
                if ap["status_code"] == 200 and not detect_soft_404(ctx.random_404_samples, ap):
                    ctx.db.upsert_baseline_stat(
                        ctx.target_id, path, sample_count=1, median_ms=round(el_ap, 2),
                        mad_ms=0.0, mean_ms=round(el_ap, 2), stddev_ms=0.0,
                        status_mode=ap["status_code"], norm_body_sha256=ap["normalized_body_sha256"],
                    )
                    ctx.register_finding(
                        "admin_unauthenticated_access", path,
                        f"Unauthenticated HTTP 200 on sensitive path {path}",
                        "curl", f"curl -sSi {ctx.base_url}{path}", {"path": path, "status": 200},
                    )
        return rb


class WhatWebScanner(BaseToolScanner):
    tool_name = "whatweb"

    def run(self, ctx: ScanContext) -> dict[str, Any]:
        r_ww = ctx.guest.run_shell(f"whatweb --log-json=- --color=never {shlex.quote(ctx.base_url + '/')}", timeout_sec=25.0)
        ww = parse_whatweb_output(r_ww.stdout)
        ctx.db.record_observation(ctx.target_id, ctx.run_id, "whatweb", ww, r_ww.stdout)
        for tech in ww["technologies"]:
            label = f"{tech['name']} {tech['version']}".strip()
            if tech["name"].lower() in ("httpserver", "x-powered-by"):
                ctx.register_finding(
                    "version_disclosure",
                    tech["name"].lower() if tech["name"].lower() == "x-powered-by" else "server",
                    f"Technology header exposed: {tech['name']}", "whatweb", f"whatweb {ctx.base_url}/", tech,
                )
            for adv in check_outdated_versions(label):
                ctx.register_finding(
                    "outdated_software", f"{adv['product']}_{adv['detected_version']}",
                    f"Outdated {adv['product']} ({adv['detected_version']} < {adv['recommended_min']})",
                    "whatweb", f"whatweb {ctx.base_url}/", adv,
                )
        return {"http_status": ww["http_status"], "tech_count": len(ww["technologies"]), "technologies": ww["technologies"]}


class NiktoScanner(BaseToolScanner):
    tool_name = "nikto"

    def run(self, ctx: ScanContext) -> dict[str, Any]:
        mt = max(4, min(int(ctx.nikto_maxtime), 60))
        r_nk = ctx.guest.run_shell(f"nikto -h {shlex.quote(ctx.base_url)} -maxtime {mt}", timeout_sec=mt + 25.0)
        nk = parse_nikto_output(r_nk.stdout)
        ctx.db.record_observation(ctx.target_id, ctx.run_id, "nikto", nk, r_nk.stdout)
        for item in nk["items"]:
            msg_low = item["message"].lower()
            if "httponly" in msg_low:
                for f in ctx.db.list_findings(target_id=ctx.target_id):
                    if f["category"] == "cookie_missing_flags":
                        ctx.register_finding(
                            "cookie_missing_flags",
                            f["title"].split("'")[1] if "'" in f["title"] else "cookie",
                            f["title"], "nikto", f"nikto -h {ctx.base_url} -maxtime {mt}", item,
                        )
            elif "appears to be outdated" in msg_low:
                for adv in check_outdated_versions(item["message"]):
                    ctx.register_finding(
                        "outdated_software", f"{adv['product']}_{adv['detected_version']}",
                        f"Outdated {adv['product']} ({adv['detected_version']} < {adv['recommended_min']})",
                        "nikto", f"nikto -h {ctx.base_url} -maxtime {mt}", adv,
                    )
        return {"item_count": nk["item_count"], "items": nk["items"][:12]}


SCANNER_REGISTRY: dict[str, BaseToolScanner] = {
    "nmap": NmapScanner(),
    "curl": CurlScanner(),
    "robots": RobotsScanner(),
    "whatweb": WhatWebScanner(),
    "nikto": NiktoScanner(),
}
