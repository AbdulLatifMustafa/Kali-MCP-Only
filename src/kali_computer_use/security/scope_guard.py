"""Hard Scope Guard: HMAC-signed scope.json enforcement + Kali nftables generator.

IMPORTANT SECURITY BOUNDARY NOTE:
Regex and command-line target extraction in `check_command()` is ONLY a best-effort
defense-in-depth pre-filter — it is NOT the security boundary. Arbitrary shell
syntax, aliases, scripts, env vars, DNS indirection, or obfuscation can bypass
static text matching. The actual enforcement boundary is kernel-level egress
filtering (`nftables` / `ip netns`) applied inside the Kali guest VM before
commands execute, failing closed if rules cannot be verified/applied.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import shlex
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

_URL_RE = re.compile(r"https?://[^\s'\"`;|&<>()]+", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_BRACKET_RE = re.compile(r"\[([0-9a-fA-F:]+(?:%[A-Za-z0-9_.-]+)?)\](?::(\d{1,5}))?")
_IPV6_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9:])([0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*)(?![A-Za-z0-9:])")
_HEX_IP_RE = re.compile(r"\b0x[0-9a-fA-F]{7,8}\b")
_INT_IP_RE = re.compile(r"(?:^|\s|//)(\d{8,10})(?=\s|$|/|:)")
_B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_OCTAL_IP_RE = re.compile(r"\b0[0-7]{1,3}(?:\.0?[0-7]{1,3}){3}\b")
_NETWORK_TOOLS = frozenset({
    "nmap", "curl", "wget", "nikto", "whatweb", "ffuf", "gobuster", "dirb",
    "sqlmap", "hydra", "nc", "ncat", "netcat", "socat", "masscan", "nuclei",
    "ssh", "scp", "sftp", "rsync", "telnet", "ftp",
    "dig", "host", "nslookup", "whois", "ping", "ping6", "traceroute", "tracepath",
    "openssl", "python", "python3",
})
_NETWORK_CMD_RE = re.compile(
    r"(?:^|[;&|`\n]|\$\()\s*(?:sudo\s+)?(?:/[A-Za-z0-9_./-]*/)?("
    + "|".join(sorted(_NETWORK_TOOLS, key=len, reverse=True))
    + r")(?=\s|$|[;&|`)\n])",
    re.IGNORECASE,
)
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$"
)
# Flags whose next token is a non-target argument (e.g. port, output file, login user)
_VALUE_FLAGS = frozenset({
    "-p", "--port", "-l", "-i", "-o", "-O", "-oX", "-oN", "-oG", "-oA",
    "-H", "-d", "-X", "-u", "-U", "-w", "-t", "-T", "-c", "-m", "-b", "-B",
    "-F", "-L", "-R", "-D", "-e", "-A", "-S", "-k", "-r", "--header",
    "--data", "--request", "--user", "--max-time", "--maxtime", "--connect-timeout",
    "--output", "--proxy", "--wordlist", "--timeout",
})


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
            if "@" in host_part:
                host_part = host_part.rsplit("@", 1)[1]
            host_part = host_part.removeprefix("@")
            if host_part.startswith("["):
                m_v6 = _IPV6_BRACKET_RE.fullmatch(host_part)
                if m_v6:
                    host = m_v6.group(1)
                    port = int(m_v6.group(2)) if m_v6.group(2) else None
                else:
                    host, port = host_part.strip("[]"), None
            else:
                # Check bare IPv6 before attempting host:port split
                bare_no_zone = host_part.split("%", 1)[0]
                try:
                    ipaddress.IPv6Address(bare_no_zone)
                    host, port = bare_no_zone, None
                except ValueError:
                    if ":" in host_part:
                        host, port_s = host_part.rsplit(":", 1)
                        port = int(port_s) if port_s.isdigit() else None
                    else:
                        host, port = host_part, None

        host = host.split("%", 1)[0]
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
            except Exception as exc:
                logging.getLogger(__name__).debug("Skipping invalid base64 candidate: %s", exc)
                continue
        return candidates

    @staticmethod
    def _has_network_tool(command: str) -> bool:
        return bool(_NETWORK_CMD_RE.search(command))

    @staticmethod
    def _extract_positional_host_candidates(command: str) -> list[str]:
        """Extract bare hostnames, user@host, @nameserver, and IPv6 tokens from command args."""
        found: list[str] = []
        for segment in re.split(r"[;&|\n]+", command):
            try:
                tokens = shlex.split(segment)
            except ValueError:
                tokens = segment.split()
            if not tokens:
                continue
            idx = 0
            # Skip leading sudo / env assignments
            while idx < len(tokens) and (tokens[idx] == "sudo" or ("=" in tokens[idx] and not tokens[idx].startswith("-"))):
                idx += 1
            if idx >= len(tokens):
                continue
            exe = tokens[idx].rsplit("/", 1)[-1].lower()
            if exe not in _NETWORK_TOOLS:
                continue
            skip_next = False
            for tok in tokens[idx + 1 :]:
                if skip_next:
                    skip_next = False
                    continue
                if tok in _VALUE_FLAGS:
                    skip_next = True
                    continue
                if tok.startswith("-"):
                    continue
                if "://" in tok or "$" in tok or "`" in tok:
                    continue
                cand = tok.strip("'\"(),;")
                if not cand:
                    continue
                if cand.startswith("@") and len(cand) > 1:
                    found.append(cand[1:])
                    continue
                if "@" in cand:
                    cand = cand.rsplit("@", 1)[1].split(":", 1)[0] if not cand.rsplit("@", 1)[1].startswith("[") else cand.rsplit("@", 1)[1]
                host_only = cand.split("/", 1)[0]
                if host_only.startswith("["):
                    m_v6 = _IPV6_BRACKET_RE.fullmatch(host_only)
                    if m_v6:
                        found.append(host_only)
                    continue
                try:
                    ipaddress.ip_address(host_only.split("%", 1)[0])
                    found.append(host_only.split("%", 1)[0])
                    continue
                except ValueError as exc:
                    logging.getLogger(__name__).debug("Candidate '%s' is not an IP literal: %s", host_only, exc)
                host_no_port = host_only.rsplit(":", 1)[0] if ":" in host_only and host_only.rsplit(":", 1)[1].isdigit() else host_only
                if host_no_port.lower() == "localhost" or _HOSTNAME_RE.fullmatch(host_no_port):
                    found.append(host_only if ":" in host_only and host_only.rsplit(":", 1)[1].isdigit() else host_no_port)
        return found

    @staticmethod
    def extract_targets_from_command(command: str) -> list[str]:
        """Extract URLs, IPv4 (incl. obfuscated), IPv6, and bare hostnames (best-effort pre-filter)."""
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
                except ValueError as exc:
                    logging.getLogger(__name__).debug("Skipping invalid IPv4 candidate '%s': %s", ip_s, exc)
            # Bracketed IPv6 (e.g. [::1]:8080 or [2001:db8::1])
            for m_v6 in _IPV6_BRACKET_RE.finditer(stripped):
                raw_v6 = m_v6.group(1).split("%", 1)[0]
                try:
                    ipaddress.IPv6Address(raw_v6)
                    _add(m_v6.group(0))
                except ValueError as exc:
                    logging.getLogger(__name__).debug("Skipping invalid bracketed IPv6 '%s': %s", raw_v6, exc)
            # Bare IPv6 (e.g. 2001:db8::1 or ::1)
            no_brackets = _IPV6_BRACKET_RE.sub(" ", stripped)
            for cand_v6 in _IPV6_CANDIDATE_RE.findall(no_brackets):
                try:
                    ipaddress.IPv6Address(cand_v6)
                    _add(cand_v6)
                except ValueError as exc:
                    logging.getLogger(__name__).debug("Skipping invalid IPv6 candidate '%s': %s", cand_v6, exc)
            # Hex IPv4 (e.g. 0x08080808 -> 8.8.8.8)
            for hx in _HEX_IP_RE.findall(stripped):
                try:
                    val = int(hx, 16)
                    if 0 <= val <= 0xFFFFFFFF:
                        _add(str(ipaddress.IPv4Address(val)))
                except ValueError as exc:
                    logging.getLogger(__name__).debug("Skipping invalid hex IPv4 '%s': %s", hx, exc)
            # Decimal integer IPv4 (e.g. 134744072 -> 8.8.8.8)
            for num_s in _INT_IP_RE.findall(stripped):
                try:
                    val = int(num_s)
                    if 16777216 <= val <= 0xFFFFFFFF:
                        _add(str(ipaddress.IPv4Address(val)))
                except ValueError as exc:
                    logging.getLogger(__name__).debug("Skipping invalid integer IPv4 '%s': %s", num_s, exc)
            # Octal IPv4 (e.g. 010.010.010.010 -> 8.8.8.8)
            for oc in _OCTAL_IP_RE.findall(stripped):
                try:
                    octets = [int(p, 8) for p in oc.split(".")]
                    if all(0 <= o <= 255 for o in octets):
                        _add(".".join(str(o) for o in octets))
                except ValueError as exc:
                    logging.getLogger(__name__).debug("Skipping invalid octal IPv4 '%s': %s", oc, exc)
            # Bare hostnames / user@host / @nameserver positional args
            for h in ScopeGuard._extract_positional_host_candidates(text):
                _add(h)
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
        """Best-effort command pre-filter. NOT the security boundary — nftables inside guest is.

        Fails closed if signature/window is invalid OR if a network tool is detected
        without any parseable target.
        """
        self._maybe_reload()
        if not self.enabled:
            return ScopeCheckResult(True, "scope_guard_disabled")
        sig_ok, sig_msg = self.verify_signature()
        if not sig_ok:
            return ScopeCheckResult(False, f"Scope signature invalid: {sig_msg}", [], [sig_msg])
        win_ok, win_msg = self._check_time_window()
        if not win_ok:
            return ScopeCheckResult(False, win_msg, [], [win_msg])
        has_net_tool = self._has_network_tool(command)
        targets = self.extract_targets_from_command(command)
        if not targets:
            if has_net_tool:
                return ScopeCheckResult(
                    False,
                    "network_tool_target_unparsed: fail-closed block (could not determine target)",
                    [],
                    ["unparsed_network_target"],
                )
            return ScopeCheckResult(True, "no_network_targets_detected")
        violations: list[str] = []
        for t in targets:
            res = self.check_target(t)
            if not res.allowed:
                violations.append(f"{t}: {res.reason}")
        if violations:
            return ScopeCheckResult(False, "; ".join(violations), targets, violations)
        return ScopeCheckResult(True, "all_targets_in_scope", targets)

    def ensure_guest_nftables(self, guest: Any) -> tuple[bool, str]:
        """Verify active kcu_scope nftables rules in read-only mode (never applies rules).

        Runs `sudo -n /usr/sbin/nft list table inet kcu_scope` on every call (no caching)
        and fails closed unless `policy drop` and the expected `comment "kcu-<hash>"`
        matching the currently rendered rules are present on the reject rule.
        """
        self._maybe_reload()
        if not self.enabled:
            return True, "scope_guard_disabled"
        sig_ok, sig_msg = self.verify_signature()
        if not sig_ok:
            return False, f"Scope signature invalid: {sig_msg}"
        win_ok, win_msg = self._check_time_window()
        if not win_ok:
            return False, win_msg

        expected_tag = self.expected_nftables_comment()
        cmd = "sudo -n /usr/sbin/nft list table inet kcu_scope"
        try:
            res = guest.run_shell(cmd, timeout_sec=15.0)
        except Exception as exc:
            return False, f"nftables verification error: {exc}"
        if getattr(res, "returncode", 1) != 0:
            err = (getattr(res, "stderr", "") or getattr(res, "stdout", "") or "non-zero exit").strip()
            return False, f"nftables verification failed: {err}"
        out = str(getattr(res, "stdout", "") or "")
        if "policy drop" not in out:
            return False, "nftables verification failed: missing 'policy drop' in inet kcu_scope"
        tag_re = re.compile(rf'reject\b[^\n]*comment\s+"{re.escape(expected_tag)}"')
        if not tag_re.search(out):
            return False, (
                f"nftables verification failed: expected reject rule comment '{expected_tag}' not found "
                "(table missing, stale, or modified — apply updated kcu_scope.nft as root)"
            )
        return True, f"nftables_verified:{expected_tag}"

    def expected_nftables_comment(
        self,
        *,
        resolve_domains: bool = False,
        resolver_fn: Callable[[str], list[str]] | None = None,
    ) -> str:
        """Return the `kcu-<sha256[:16]>` comment tag computed over rules without the comment."""
        raw_rules = self._render_nftables_rules_raw(
            resolve_domains=resolve_domains,
            resolver_fn=resolver_fn,
            reject_comment=None,
        )
        digest = hashlib.sha256(raw_rules.encode("utf-8")).hexdigest()[:16]
        return f"kcu-{digest}"

    @staticmethod
    def _default_resolve_domain(domain: str) -> list[str]:
        ips: list[str] = []
        try:
            infos = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            logging.getLogger(__name__).debug("DNS resolution failed for '%s': %s", domain, exc)
            return []
        for info in infos:
            sockaddr = info[4]
            if sockaddr and isinstance(sockaddr[0], str):
                ip_s = sockaddr[0].split("%", 1)[0]
                if ip_s not in ips:
                    ips.append(ip_s)
        return ips

    def _render_nftables_rules_raw(
        self,
        *,
        resolve_domains: bool = False,
        resolver_fn: Callable[[str], list[str]] | None = None,
        reject_comment: str | None = None,
    ) -> str:
        """Build the nftables ruleset text, optionally attaching a comment to the reject rule."""
        self._maybe_reload()
        v4_allowed = [str(n) for n in self._allowed_networks() if n.version == 4]
        v4_blocked = [str(n) for n in self._blocked_networks() if n.version == 4]
        v6_allowed = [str(n) for n in self._allowed_networks() if n.version == 6]
        v6_blocked = [str(n) for n in self._blocked_networks() if n.version == 6]
        blocked_nets = self._blocked_networks()
        rate = max(1, min(int(self.data.get("max_requests_per_sec", 10)), 1000))
        lines = [
            "table inet kcu_scope {}",
            "flush table inet kcu_scope",
            "table inet kcu_scope {",
            "  chain output {",
            "    type filter hook output priority 0; policy drop;",
            "    oif \"lo\" accept",
            "    ct state established,related accept",
        ]

        # Restrict DNS strictly to explicitly configured resolvers (fail closed if empty)
        for res_raw in self.data.get("allowed_dns_resolvers", []) or []:
            try:
                res_ip = ipaddress.ip_address(str(res_raw).strip())
            except ValueError as exc:
                logging.getLogger(__name__).debug("Skipping invalid DNS resolver '%s': %s", res_raw, exc)
                continue
            if res_ip.version == 4:
                lines.append(f"    ip daddr {res_ip} udp dport 53 accept")
                lines.append(f"    ip daddr {res_ip} tcp dport 53 accept")
            else:
                lines.append(f"    ip6 daddr {res_ip} udp dport 53 accept")
                lines.append(f"    ip6 daddr {res_ip} tcp dport 53 accept")

        for b in v4_blocked:
            lines.append(f"    ip daddr {b} drop")
        for b6 in v6_blocked:
            lines.append(f"    ip6 daddr {b6} drop")

        seen_v4: set[str] = set()
        seen_v6: set[str] = set()
        for a in v4_allowed:
            if a.startswith("127.") or a in seen_v4:
                continue
            seen_v4.add(a)
            lines.append(f"    ip daddr {a} limit rate {rate}/second accept")
        for a6 in v6_allowed:
            if a6 in ("::1/128", "::1") or a6 in seen_v6:
                continue
            seen_v6.add(a6)
            lines.append(f"    ip6 daddr {a6} limit rate {rate}/second accept")

        # Handle allowed_domains via static mapping or optional resolver callback
        static_domain_ips = self.data.get("allowed_domain_ips") or {}
        active_resolver = resolver_fn or (self._default_resolve_domain if resolve_domains else None)
        for dom_raw in self.data.get("allowed_domains", []) or []:
            dom = str(dom_raw).strip().lower().rstrip(".")
            if not dom or dom == "localhost":
                continue
            if dom.startswith("*."):
                lines.append(f"    # NOTE: wildcard domain '{dom}' cannot be enforced directly by nftables; use explicit CIDRs/IPs")
                continue
            cand_ips = [str(x).strip() for x in (static_domain_ips.get(dom) or [])]
            if not cand_ips and active_resolver is not None:
                cand_ips = [str(x).strip() for x in (active_resolver(dom) or [])]
            if not cand_ips:
                lines.append(f"    # NOTE: domain '{dom}' has no resolved IPs; blocked by policy drop (fail-closed)")
                continue
            for ip_s in cand_ips:
                try:
                    ip_obj = ipaddress.ip_address(ip_s)
                except ValueError as exc:
                    logging.getLogger(__name__).debug("Skipping invalid resolved IP '%s' for '%s': %s", ip_s, dom, exc)
                    continue
                if any(ip_obj in bnet for bnet in blocked_nets):
                    lines.append(f"    # NOTE: resolved IP {ip_obj} for '{dom}' is in blocked_cidrs; omitted")
                    continue
                if ip_obj.version == 4:
                    cidr = f"{ip_obj}/32"
                    if cidr not in seen_v4:
                        seen_v4.add(cidr)
                        lines.append(f"    ip daddr {cidr} limit rate {rate}/second accept # domain:{dom}")
                else:
                    cidr = f"{ip_obj}/128"
                    if cidr not in seen_v6:
                        seen_v6.add(cidr)
                        lines.append(f"    ip6 daddr {cidr} limit rate {rate}/second accept # domain:{dom}")

        if reject_comment:
            lines.append(f'    counter reject with icmpx type admin-prohibited comment "{reject_comment}"')
        else:
            lines.append("    counter reject with icmpx type admin-prohibited")
        lines.append("  }")
        lines.append("}")
        return "\n".join(lines) + "\n"

    def render_nftables_rules(
        self,
        *,
        resolve_domains: bool = False,
        resolver_fn: Callable[[str], list[str]] | None = None,
    ) -> str:
        """Generate an idempotent egress nftables ruleset with a SHA-256 tag on the reject rule.

        The comment `kcu-<sha256[:16]>` is computed over the exact ruleset without the comment.
        - Restricts DNS (port 53) strictly to `allowed_dns_resolvers` (no wildcard DNS allow).
        - Handles concrete `allowed_domains` using static `allowed_domain_ips` or `resolver_fn`
          (and skips any resolved IP matching `blocked_cidrs`).
        - Wildcard domains cannot be enforced directly by nftables and are commented as such.
        """
        raw = self._render_nftables_rules_raw(
            resolve_domains=resolve_domains,
            resolver_fn=resolver_fn,
            reject_comment=None,
        )
        tag = f"kcu-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]}"
        return self._render_nftables_rules_raw(
            resolve_domains=resolve_domains,
            resolver_fn=resolver_fn,
            reject_comment=tag,
        )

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
