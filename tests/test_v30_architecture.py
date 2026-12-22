"""Architecture & v3.0 refactoring tests: inheritance, slim server, smart helpers & fault tolerance."""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

from kali_computer_use.core import (
    BaseParser,
    BaseSQLiteRepository,
    BaseToolRegistrar,
    canonical_json,
    clamp,
    cleanup_stale_files,
    parse_target_url,
    safe_unlink,
    sha256_text,
    single_line,
    ttl_lru_memo,
)
from kali_computer_use.mcp_server import build_server
from kali_computer_use.parsers import PARSER_REGISTRY
from kali_computer_use.storage.security_db import SecurityDB
from kali_computer_use.toolsets import TOOLSET_CLASSES


def test_mcp_server_is_slim_and_uses_modular_toolsets(tmp_config, session_mgr) -> None:
    mcp_path = Path(__file__).resolve().parent.parent / "src" / "kali_computer_use" / "mcp_server.py"
    loc = len(mcp_path.read_text(encoding="utf-8").splitlines())
    assert loc < 120, f"mcp_server.py grew too large ({loc} lines)"

    assert len(TOOLSET_CLASSES) == 4
    for cls in TOOLSET_CLASSES:
        assert issubclass(cls, BaseToolRegistrar)

    srv, _ = build_server(tmp_config, session_manager=session_mgr)
    tools = asyncio.run(srv.list_tools())
    assert len(tools) == 58


def test_parsers_inherit_base_parser_and_survive_malformed_input() -> None:
    assert set(PARSER_REGISTRY.keys()) == {"nmap", "curl", "whatweb", "nikto", "robots_txt"}
    for name, parser in PARSER_REGISTRY.items():
        assert isinstance(parser, BaseParser)
        assert parser.parse("")["empty"] is True
        res = parser.safe_parse("<<<MALFORMED:::BINARY\x00DATA>>>")
        assert isinstance(res, dict) and res["tool"] == name


def test_security_db_inherits_base_repo_and_prunes_safely(tmp_path: Path) -> None:
    db = SecurityDB(tmp_path / "arch.db")
    try:
        assert isinstance(db, BaseSQLiteRepository)
        eid = db.ensure_engagement("e1")
        tid = db.upsert_target(eid, "http://127.0.0.1:8080", "127.0.0.1", 8080)
        db.record_observation(tid, "r1", "curl", {"status": 200}, "raw")
        # Backdate one observation so prune_old_observations removes it
        db.execute("UPDATE observations SET observed_at = '2020-01-01T00:00:00+00:00'")
        removed = db.prune_old_observations(max_age_days=30)
        assert removed == 1
        db.vacuum()
    finally:
        db.close()


def test_core_helpers_caching_url_normalization_and_cleanup(tmp_path: Path) -> None:
    assert clamp(150, 0, 100) == 100.0
    assert clamp(-5, 0, 100) == 0.0
    assert len(sha256_text("abc")) == 64
    assert canonical_json({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    assert single_line("a\nb\nc", 10) == "a | b | c"

    u = parse_target_url("127.0.0.1:8080/admin")
    assert u["scheme"] == "http" and u["host"] == "127.0.0.1" and u["port"] == 8080 and u["path"] == "/admin"

    calls = {"n": 0}

    @ttl_lru_memo(maxsize=2, ttl_sec=0.3)
    def expensive(x: int) -> int:
        calls["n"] += 1
        return x * 2

    assert expensive(3) == 6 and expensive(3) == 6
    assert calls["n"] == 1
    assert expensive(3, _bypass_cache=True) == 6
    assert calls["n"] == 2
    time.sleep(0.35)
    assert expensive(3) == 6
    assert calls["n"] == 3

    stale = tmp_path / "old.tmp"
    fresh = tmp_path / "new.tmp"
    stale.write_text("old", encoding="utf-8")
    fresh.write_text("new", encoding="utf-8")
    old_ts = time.time() - 48 * 3600
    os.utime(stale, (old_ts, old_ts))
    cleaned = cleanup_stale_files(tmp_path, max_age_hours=24.0, pattern="*.tmp")
    assert cleaned["removed"] == 1 and not stale.exists() and fresh.exists()
    assert safe_unlink(fresh, tmp_path / "missing.tmp") == 1
