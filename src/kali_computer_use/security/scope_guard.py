"""Hard Scope Guard: HMAC-signed scope.json enforcement + Kali nftables generator."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

_URL_RE = re.compile(r"https?://[^\s'\"`;|&<>()]+", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HEX_IP_RE = re.compile(r"\b0x[0-9a-fA-F]{7,8}\b")
_INT_IP_RE = re.compile(r"(?:^|\s|//)(\d{8,10})(?=\s|$|/|:)")
_B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_OCTAL_IP_RE = re.compile(r"\b0[0-7]{1,3}(?:\.0?[0-7]{1,3}){3}\b")
_NETWORK_CMD_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:sudo\s+)?(?:nmap|curl|wget|nikto|whatweb|ffuf|gobuster|dirb|sqlmap|hydra|nc|ncat|masscan|nuclei|python3?)\b",
    re.IGNORECASE,
)


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Decode hex (0x08080808), decimal (134744072), or octal (010.010.010.010) IPv4 forms."""
    h = host.strip().lower()
    if not h:
        return None
    if re.fullmatch(r"0x[0-9a-f]{1,8}", h):
        val = int(h, 16)
        if 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    if re.fullmatch(r"\d{8,10}", h):
        val = int(h)
        if 16777216 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val)
    if re.fullmatch(r"0[0-7]{1,3}(?:\.0?[0-7]{1,3}){3}", h):
        octets = [int(p, 8) for p in h.split(".")]
        if all(0 <= o <= 255 for o in octets):
            return ipaddress.IPv4Address(".".join(str(o) for o in octets))
    return None


def _canonical_payload(data: dict[str, Any]) -> bytes:
    cleaned = {k: v for k, v in data.items() if k != "hmac_sha256"}
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def compute_scope_hmac(data: dict[str, Any], secret_key: str) -> str:
    return hmac.new(secret_key.encode("utf-8"), _canonical_payload(data), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class ScopeCheckResult:
    allowed: bool
    reason: str
    targets_checked: list[str] = field(default_factory=list)
    violations: list[str] = field(default_factory=list)


class ScopeGuard:
    """Validates targets against scope.json (CIDRs, domains, blocked CIDRs, time window, HMAC)."""

    def __init__(self, scope_path: str | Path, secret_env: str = "KCU_SCOPE_SECRET") -> None:
        self.scope_path = Path(scope_path)
        self.secret_env = secret_env
        self._mtime: float = 0.0
        self.data: dict[str, Any] = {}
        self.enabled: bool = False
        self.reload()

    def reload(self) -> None:
        if not self.scope_path.is_file():
            self.enabled = False
            self.data = {}
            return
        try:
            self._mtime = self.scope_path.stat().st_mtime
            self.data = json.loads(self.scope_path.read_text(encoding="utf-8"))
            self.enabled = bool(self.data.get("enabled", True))
        except Exception as exc:
            raise ValueError(f"Invalid scope.json at {self.scope_path}: {exc}") from exc

    def _maybe_reload(self) -> None:
        if self.scope_path.is_file():
            cur = self.scope_path.stat().st_mtime
            if cur != self._mtime:
                self.reload()

    def verify_signature(self) -> tuple[bool, str]:
        secret = os.environ.get(self.secret_env, "")
        sig = str(self.data.get("hmac_sha256") or "")
        if not secret:
            return (True, "unsigned_mode_no_env_secret") if not sig else (False, f"signature_present_but_{self.secret_env}_unset")
        if not sig:
            return False, "missing_hmac_sha256_signature"
        expected = compute_scope_hmac(self.data, secret)
        if hmac.compare_digest(expected, sig):
            return True, "signature_valid"
        return False, "hmac_sha256_mismatch"

    def _check_time_window(self) -> tuple[bool, str]:
        now = datetime.now(timezone.utc)
        vf = self.data.get("valid_from")
        vu = self.data.get("valid_until")
        if vf and now < _parse_iso(str(vf)):
            return False, f"Scope not valid yet (valid_from={vf})"
        if vu and now > _parse_iso(str(vu)):
            return False, f"Scope expired (valid_until={vu})"
        return True, "window_ok"

    def _allowed_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(c, strict=False) for c in self.data.get("allowed_cidrs", [])]

    def _blocked_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(c, strict=False) for c in self.data.get("blocked_cidrs", [])]

    def _domain_allowed(self, host: str) -> bool:
        h = host.lower().strip(".")
        if h == "localhost":
            return any(ipaddress.ip_address("127.0.0.1") in net for net in self._allowed_networks() if net.version == 4)
        for pat in self.data.get("allowed_domains", []):
            p = str(pat).lower().strip(".")
            if p.startswith("*.") and (h == p[2:] or h.endswith(p[1:])):
                return True
            if h == p:
                return True
        return False

    def check_target(self, target: str) -> ScopeCheckResult:
        """Check a single URL, host, or IP[:port] against scope rules."""
        self._maybe_reload()
        if not self.enabled:
            return ScopeCheckResult(True, "scope_guard_disabled", [target])

        sig_ok, sig_msg = self.verify_signature()
        if not sig_ok:
            return ScopeCheckResult(False, f"Scope signature invalid: {sig_msg}", [target], [sig_msg])

        win_ok, win_msg = self._check_time_window()
        if not win_ok:
            return ScopeCheckResult(False, win_msg, [target], [win_msg])

        raw = target.strip()
        if "://" in raw:
            parsed = urlparse(raw)
            host = parsed.hostname or ""
            port = parsed.port
        else:
            host_part = raw.split("/")[0]
            if ":" in host_part and not host_part.startswith("["):
                host, port_s = host_part.rsplit(":", 1)
                port = int(port_s) if port_s.isdigit() else None
            else:
                host, port = host_part.strip("[]"), None

        if not host:
            return ScopeCheckResult(False, f"Could not parse target host: {target}", [target], ["invalid_host"])

        allowed_ports = self.data.get("allowed_ports")
        if port is not None and allowed_ports and int(port) not in {int(p) for p in allowed_ports}:
            return ScopeCheckResult(False, f"Port {port} not in allowed_ports", [target], [f"port_denied:{port}"])

        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            obf_ip = _parse_obfuscated_ipv4(host)
            if obf_ip is not None:
                ip = obf_ip
            else:
                if self._domain_allowed(host):
                    return ScopeCheckResult(True, "domain_in_scope", [target])
                return ScopeCheckResult(False, f"Domain '{host}' is outside allowed_domains", [target], [f"out_of_scope_domain:{host}"])

        for bnet in self._blocked_networks():
            if ip in bnet:
                return ScopeCheckResult(False, f"IP {ip} is in blocked_cidrs ({bnet})", [target], [f"blocked_ip:{ip}"])
        if any(ip in anet for anet in self._allowed_networks()):
            return ScopeCheckResult(True, "ip_in_scope", [target])
        return ScopeCheckResult(False, f"IP {ip} is outside allowed_cidrs", [target], [f"out_of_scope_ip:{ip}"])

    @staticmethod
    def _deobfuscate_candidates(command: str) -> list[str]:
        """Expand URL-encoded and inline base64 segments to resist simple command evasion."""
        candidates = [command]
        dec_url = unquote(command)
        if dec_url != command:
            candidates.append(dec_url)
        for chunk in _B64_CHUNK_RE.findall(command):
            try:
                pad = chunk + "=" * (-len(chunk) % 4)
                raw = base64.b64decode(pad, validate=True).decode("utf-8", errors="ignore")
                if raw and any(ch in raw for ch in (".", ":")):
                    candidates.append(raw)
            except Exception:
                continue
        return candidates

    @staticmethod
    def extract_targets_from_command(command: str) -> list[str]:
        """Extract URLs and IPv4 literals (including hex/decimal/octal/base64/URL-encoded forms)."""
        if not _NETWORK_CMD_RE.search(command):
            return []
        targets: list[str] = []
        seen: set[str] = set()

        def _add(val: str) -> None:
            if val not in seen:
                seen.add(val)
                targets.append(val)

        for text in ScopeGuard._deobfuscate_candidates(command):
            for u in _URL_RE.findall(text):
                _add(u)
            stripped = _URL_RE.sub(" ", text)
            for ip_s in _IP_RE.findall(stripped):
                try:
                    ipaddress.ip_address(ip_s)
                    _add(ip_s)
                except ValueError:
                    pass
            # Hex IPv4 (e.g. 0x08080808 -> 8.8.8.8)
            for hx in _HEX_IP_RE.findall(stripped):
                try:
                    val = int(hx, 16)
                    if 0 <= val <= 0xFFFFFFFF:
                        _add(str(ipaddress.IPv4Address(val)))
                except ValueError:
                    pass
            # Decimal integer IPv4 (e.g. 134744072 -> 8.8.8.8)
            for num_s in _INT_IP_RE.findall(stripped):
                try:
                    val = int(num_s)
                    if 16777216 <= val <= 0xFFFFFFFF:
                        _add(str(ipaddress.IPv4Address(val)))
                except ValueError:
                    pass
            # Octal IPv4 (e.g. 010.010.010.010 -> 8.8.8.8)
            for oc in _OCTAL_IP_RE.findall(stripped):
                try:
                    octets = [int(p, 8) for p in oc.split(".")]
                    if all(0 <= o <= 255 for o in octets):
                        _add(".".join(str(o) for o in octets))
                except ValueError:
                    pass
        return targets

    def render_namespace_wrapper(self, netns_name: str = "kcu_scoped") -> str:
        """Generate a strict Linux network namespace + nftables isolation script for Kali."""
        nft = self.render_nftables_rules().rstrip()
        return (
            f"#!/usr/bin/env bash\n"
            f"set -euo pipefail\n"
            f"NS='{netns_name}'\n"
            f"ip netns list | grep -qw \"$NS\" || ip netns add \"$NS\"\n"
            f"ip netns exec \"$NS\" ip link set lo up\n"
            f"ip netns exec \"$NS\" nft -f - << 'NFT_EOF'\n"
            f"{nft}\n"
            f"NFT_EOF\n"
            f"echo \"Namespace $NS isolated with kcu_scope nftables rules\"\n"
        )

    def check_command(self, command: str) -> ScopeCheckResult:
        self._maybe_reload()
        if not self.enabled:
            return ScopeCheckResult(True, "scope_guard_disabled")
        targets = self.extract_targets_from_command(command)
        if not targets:
            return ScopeCheckResult(True, "no_network_targets_detected")
        violations: list[str] = []
        for t in targets:
            res = self.check_target(t)
            if not res.allowed:
                violations.append(f"{t}: {res.reason}")
        if violations:
            return ScopeCheckResult(False, "; ".join(violations), targets, violations)
        return ScopeCheckResult(True, "all_targets_in_scope", targets)

    def render_nftables_rules(self) -> str:
        """Generate a strict egress nftables ruleset enforcing allowed_cidrs & rate limit inside Kali."""
        self._maybe_reload()
        v4_allowed = [str(n) for n in self._allowed_networks() if n.version == 4]
        v4_blocked = [str(n) for n in self._blocked_networks() if n.version == 4]
        rate = max(1, min(int(self.data.get("max_requests_per_sec", 10)), 1000))
        lines = [
            "flush table inet kcu_scope",
            "table inet kcu_scope {",
            "  chain output {",
            "    type filter hook output priority 0; policy drop;",
            "    oif \"lo\" accept",
            "    ct state established,related accept",
            "    udp dport 53 accept",
            "    tcp dport 53 accept",
        ]
        for b in v4_blocked:
            lines.append(f"    ip daddr {b} drop")
        for a in v4_allowed:
            if a.startswith("127."):
                continue
            lines.append(f"    ip daddr {a} limit rate {rate}/second accept")
        lines.append("    counter reject with icmp type admin-prohibited")
        lines.append("  }")
        lines.append("}")
        return "\n".join(lines) + "\n"

    def status(self) -> dict[str, Any]:
        self._maybe_reload()
        sig_ok, sig_msg = self.verify_signature() if self.enabled else (True, "disabled")
        win_ok, win_msg = self._check_time_window() if self.enabled else (True, "disabled")
        return {
            "enabled": self.enabled,
            "scope_path": str(self.scope_path),
            "engagement_id": self.data.get("engagement_id"),
            "authorized_by": self.data.get("authorized_by"),
            "valid_from": self.data.get("valid_from"),
            "valid_until": self.data.get("valid_until"),
            "window_ok": win_ok,
            "window_status": win_msg,
            "signature_ok": sig_ok,
            "signature_status": sig_msg,
            "allowed_cidrs": self.data.get("allowed_cidrs", []),
            "allowed_domains": self.data.get("allowed_domains", []),
            "blocked_cidrs": self.data.get("blocked_cidrs", []),
            "allowed_ports": self.data.get("allowed_ports", []),
            "max_requests_per_sec": self.data.get("max_requests_per_sec", 10),
            "scope_sha256": hashlib.sha256(_canonical_payload(self.data)).hexdigest() if self.data else None,
        }
