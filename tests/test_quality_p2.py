"""P2 quality and architecture regression tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from kali_computer_use.security.scope_guard import ScopeGuard


def test_no_circular_import_between_scanner_and_intelligence() -> None:
    src = str(Path(__file__).resolve().parent.parent / "src")
    # Import scanner.pipeline directly first in a fresh interpreter
    out1 = subprocess.check_output(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {src!r}); import kali_computer_use.scanner.pipeline; print('ok')"],
        text=True,
    ).strip()
    assert out1 == "ok"

    # Import intelligence.team_engine directly first in a fresh interpreter
    out2 = subprocess.check_output(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {src!r}); import kali_computer_use.intelligence.team_engine; print('ok')"],
        text=True,
    ).strip()
    assert out2 == "ok"

    # Assert intelligence does not import scanner at runtime
    check_code = (
        f"import sys; sys.path.insert(0, {src!r}); "
        "import kali_computer_use.intelligence.team_engine; "
        "print('kali_computer_use.scanner.pipeline' in sys.modules)"
    )
    loaded = subprocess.check_output([sys.executable, "-c", check_code], text=True).strip()
    assert loaded == "False", "intelligence.team_engine must not runtime-import scanner.pipeline"


def test_render_nftables_rules_is_idempotent(tmp_path: Path) -> None:
    sp = tmp_path / "scope.json"
    sp.write_text(json.dumps({
        "enabled": True,
        "allowed_cidrs": ["127.0.0.1/32", "10.10.0.0/16", "::1/128", "fd00::/64"],
        "blocked_cidrs": ["169.254.169.254/32"],
        "max_requests_per_sec": 10,
    }), encoding="utf-8")
    sg = ScopeGuard(sp)
    lines = [ln.strip() for ln in sg.render_nftables_rules().splitlines() if ln.strip()]
    assert lines[0] == "table inet kcu_scope {}", f"Must ensure table exists before flush, got: {lines[:3]}"
    assert lines[1] == "flush table inet kcu_scope"
    assert lines[2] == "table inet kcu_scope {"
    assert any("ip6 daddr fd00::/64" in ln for ln in lines)


def test_version_and_tool_count_metadata_consistent() -> None:
    import re

    import tomllib

    from kali_computer_use import __version__
    from kali_computer_use.permissions import TOOL_LEVELS

    root = Path(__file__).resolve().parent.parent
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == __version__ == "3.0.0"
    assert f"{len(TOOL_LEVELS)} tools" in pyproject["project"]["description"]

    main_src = (root / "src" / "kali_computer_use" / "__main__.py").read_text(encoding="utf-8")
    assert "44 tools" not in main_src
    assert f"{len(TOOL_LEVELS)} tools" in main_src

    readme = (root / "README.md").read_text(encoding="utf-8")
    assert f"{len(TOOL_LEVELS)} tools" in readme
    assert "58" in re.search(r"MCP%20Tools-(\d+)", readme).group(1)


def test_scanner_has_one_class_per_tool_and_no_silent_except_pass() -> None:
    import ast

    from kali_computer_use.scanner import tools as scanner_tools

    for cls_name in ("BaseToolScanner", "NmapScanner", "CurlScanner", "RobotsScanner", "WhatWebScanner", "NiktoScanner"):
        assert hasattr(scanner_tools, cls_name), f"Missing scanner class: {cls_name}"
    assert set(scanner_tools.SCANNER_REGISTRY.keys()) == {"nmap", "curl", "robots", "whatweb", "nikto"}

    src_root = Path(__file__).resolve().parent.parent / "src" / "kali_computer_use"
    silent: list[str] = []
    for p in sorted(src_root.rglob("*.py")):
        tree = ast.parse(p.read_text(encoding="utf-8"), str(p))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.ExceptHandler)
                and len(node.body) == 1
                and isinstance(node.body[0], ast.Pass)
            ):
                    silent.append(f"{p.relative_to(src_root)}:{node.lineno}")
    assert not silent, f"Found silent except: pass blocks: {silent}"


def test_nftables_restricts_dns_and_handles_allowed_domains(tmp_path: Path) -> None:
    sp = tmp_path / "scope.json"
    sp.write_text(json.dumps({
        "enabled": True,
        "allowed_cidrs": ["127.0.0.1/32"],
        "allowed_domains": ["localhost", "lab.local", "*.wild.local", "blocked-alias.local"],
        "blocked_cidrs": ["169.254.169.254/32"],
        "allowed_dns_resolvers": ["10.0.2.3", "fd00::53"],
        "max_requests_per_sec": 10,
    }), encoding="utf-8")
    sg = ScopeGuard(sp)

    fake_dns = {
        "lab.local": ["10.10.10.5", "2001:db8:1::5"],
        "blocked-alias.local": ["169.254.169.254"],
    }
    nft = sg.render_nftables_rules(resolver_fn=lambda d: fake_dns.get(d, []))

    # Must NEVER have unrestricted port 53 accept rules
    for ln in nft.splitlines():
        s = ln.strip()
        assert s != "udp dport 53 accept", f"Found unrestricted UDP DNS rule: {s}"
        assert s != "tcp dport 53 accept", f"Found unrestricted TCP DNS rule: {s}"

    # Must allow DNS only to configured resolvers
    assert "ip daddr 10.0.2.3 udp dport 53 accept" in nft
    assert "ip daddr 10.0.2.3 tcp dport 53 accept" in nft
    assert "ip6 daddr fd00::53 udp dport 53 accept" in nft
    assert "ip6 daddr fd00::53 tcp dport 53 accept" in nft

    # Allowed domain resolved IPs are added, blocked CIDR alias is NOT added
    assert "ip daddr 10.10.10.5/32 limit rate 10/second accept" in nft
    assert "ip6 daddr 2001:db8:1::5/128 limit rate 10/second accept" in nft
    assert "169.254.169.254/32 limit rate" not in nft
    # Wildcard domain documented as not directly enforceable
    assert "wild.local" in nft and "wildcard" in nft.lower()

    # Empty resolvers list -> NO external port 53 accept rules (fail closed)
    sp_nodns = tmp_path / "scope_nodns.json"
    sp_nodns.write_text(json.dumps({
        "enabled": True,
        "allowed_cidrs": ["127.0.0.1/32"],
    }), encoding="utf-8")
    sg_nodns = ScopeGuard(sp_nodns)
    nft_nodns = sg_nodns.render_nftables_rules()
    assert "dport 53" not in nft_nodns

    # Example scope config and README must document allowed_dns_resolvers
    root = Path(__file__).resolve().parent.parent
    example_scope = json.loads((root / "config" / "scope.example.json").read_text(encoding="utf-8"))
    assert example_scope.get("allowed_dns_resolvers")
    assert "allowed_dns_resolvers" in (root / "README.md").read_text(encoding="utf-8")


def test_guest_password_env_name_consistent() -> None:
    from kali_computer_use.config import AppConfig

    root = Path(__file__).resolve().parent.parent
    example_cfg = json.loads((root / "config" / "config.example.json").read_text(encoding="utf-8"))
    default_env = AppConfig().guest_password_env
    assert default_env == example_cfg["guest_password_env"] == "KCU_GUEST_PASSWORD"
    assert default_env in (root / "README.md").read_text(encoding="utf-8")
    assert default_env in (root / "SECURITY.md").read_text(encoding="utf-8")
