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
            if isinstance(node, ast.ExceptHandler):
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    silent.append(f"{p.relative_to(src_root)}:{node.lineno}")
    assert not silent, f"Found silent except: pass blocks: {silent}"
