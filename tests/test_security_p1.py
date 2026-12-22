"""P1 hardening regression tests (secret reads, large writes, path restrictions)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from kali_computer_use.guest_bridge import GuestExecResult
from kali_computer_use.mcp_server import build_server
from kali_computer_use.permissions import PermissionManager
from kali_computer_use.state import ControlStateStore


def _content(result):
    return result.content if hasattr(result, "content") else result


def test_read_search_copy_from_deny_secrets_and_resolve_symlinks(tmp_path: Path) -> None:
    store = ControlStateStore(tmp_path / "state.json", default_permission_level=3)
    realpaths = {
        "/tmp/link_to_shadow": "/etc/shadow",
        "/tmp/link_to_ssh": "/home/kcu-agent/.ssh",
        "/tmp/link_to_env": "/home/kcu-agent/app/.env",
        "~/.ssh/id_rsa": "/home/kcu-agent/.ssh/id_rsa",
        "~/.ssh/id_ed25519": "/home/kcu-agent/.ssh/id_ed25519",
        "~/.gnupg/secring.gpg": "/home/kcu-agent/.gnupg/secring.gpg",
        "~/.aws/credentials": "/home/kcu-agent/.aws/credentials",
        "/etc/shadow": "/etc/shadow",
        "/etc/gshadow": "/etc/gshadow",
        "/etc/sudoers": "/etc/sudoers",
        "/etc/ssl/private/server.key": "/etc/ssl/private/server.key",
        "/home/kcu-agent/app/.env": "/home/kcu-agent/app/.env",
        "/home/kcu-agent/app/.env.local": "/home/kcu-agent/app/.env.local",
        "/home/kcu-agent/api_token.txt": "/home/kcu-agent/api_token.txt",
        "/home/kcu-agent/cert.pem": "/home/kcu-agent/cert.pem",
        "/home/kcu-agent/report.txt": "/home/kcu-agent/report.txt",
        "/home/kcu-agent/notes": "/home/kcu-agent/notes",
        "/etc": "/etc",
        "/": "/",
        "/proc/1/environ": "/proc/1/environ",
    }
    pm = PermissionManager(store, resolve_guest_path_fn=lambda p: realpaths[p])

    must_be_l4 = [
        ("kali_read_file", {"path": "~/.ssh/id_rsa"}),
        ("kali_read_file", {"path": "/etc/shadow"}),
        ("kali_read_file", {"path": "/etc/gshadow"}),
        ("kali_read_file", {"path": "/etc/sudoers"}),
        ("kali_read_file", {"path": "/etc/ssl/private/server.key"}),
        ("kali_read_file", {"path": "~/.gnupg/secring.gpg"}),
        ("kali_read_file", {"path": "~/.aws/credentials"}),
        ("kali_read_file", {"path": "/home/kcu-agent/app/.env"}),
        ("kali_read_file", {"path": "/home/kcu-agent/app/.env.local"}),
        ("kali_read_file", {"path": "/home/kcu-agent/api_token.txt"}),
        ("kali_read_file", {"path": "/home/kcu-agent/cert.pem"}),
        ("kali_read_file", {"path": "/proc/1/environ"}),
        ("kali_read_file", {"path": "/tmp/link_to_shadow"}),
        ("kali_search_files", {"path": "/tmp/link_to_ssh", "pattern": "*", "content_search": False}),
        ("kali_search_files", {"path": "/etc", "pattern": "root", "content_search": True}),
        ("kali_search_files", {"path": "/", "pattern": "password", "content_search": True}),
        ("kali_copy_from", {"guest_path": "~/.ssh/id_ed25519", "host_path": "a"}),
        ("kali_copy_from", {"guest_path": "/etc/shadow", "host_path": "a"}),
        ("kali_copy_from", {"guest_path": "/tmp/link_to_env", "host_path": "a"}),
    ]
    for tool, params in must_be_l4:
        dec = pm.evaluate(tool, params)
        assert dec.allowed is False and dec.required_level == 4, f"Expected L4 for {tool} {params}, got {dec}"

    # Normal non-secret paths remain allowed
    assert pm.evaluate("kali_read_file", {"path": "/home/kcu-agent/report.txt"}).allowed is True
    assert pm.evaluate("kali_search_files", {"path": "/home/kcu-agent/notes", "pattern": "*.md"}).allowed is True
    assert pm.evaluate("kali_copy_from", {"guest_path": "/home/kcu-agent/report.txt", "host_path": "a"}).allowed is True

    # Guest resolution failure -> fail closed to Level 4
    pm_err = PermissionManager(store, resolve_guest_path_fn=lambda p: (_ for _ in ()).throw(RuntimeError("guest error")))
    assert pm_err.evaluate("kali_read_file", {"path": "/home/kcu-agent/report.txt"}).required_level == 4
    assert pm_err.evaluate("kali_search_files", {"path": "/home/kcu-agent/notes", "pattern": "*.md"}).required_level == 4
    assert pm_err.evaluate("kali_copy_from", {"guest_path": "/home/kcu-agent/report.txt", "host_path": "a"}).required_level == 4


def test_kali_read_file_and_search_accept_approval_id(tmp_config, session_mgr, fake_guest) -> None:
    orig_run = fake_guest.run_shell
    fake_guest.run_shell = lambda cmd, **kw: (
        GuestExecResult(0, "/etc/shadow\n", "") if "realpath" in cmd else orig_run(cmd, **kw)
    )
    srv, _ = build_server(tmp_config, session_manager=session_mgr)
    r_blk = json.loads(_content(asyncio.run(srv.call_tool("kali_read_file", {"path": "/etc/shadow"})))[0].text)
    assert r_blk["ok"] is False and r_blk["error"]["required_level"] == 4
    aid = r_blk["error"]["approval_id"]
    session_mgr.state.decide_approval(aid, approve=True)
    r_ok = json.loads(_content(asyncio.run(srv.call_tool("kali_read_file", {"path": "/etc/shadow", "approval_id": aid})))[0].text)
    assert r_ok["ok"] is True


def test_write_file_transfers_50kb_and_1mb_via_temp_file(fake_guest) -> None:
    import hashlib

    from kali_computer_use.guest_ops import GuestOperations

    ops = GuestOperations(fake_guest)
    transferred: list[tuple[Path, str, bytes]] = []

    def fake_copy_to(host_path: str, guest_path: str, **kw):
        p = Path(host_path)
        data = p.read_bytes()
        transferred.append((p, guest_path, data))
        return {"direction": "host_to_guest", "host_path": host_path, "guest_path": guest_path, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}

    fake_guest.copy_to = fake_copy_to

    for size_bytes in (50 * 1024, 1024 * 1024):
        transferred.clear()
        fake_guest.commands.clear()
        payload = ("A1b2C3d4" * (size_bytes // 8 + 1))[:size_bytes]
        expected_bytes = payload.encode("utf-8")

        def fake_shell(cmd: str, _sz=size_bytes, **kw):
            fake_guest.commands.append((cmd, kw.get("with_gui_env", False)))
            assert len(cmd) < 4096, f"write_file command line too large ({len(cmd)} bytes) — content passed on argv!"
            return GuestExecResult(0, json.dumps({"path": "/tmp/big.txt", "bytes_written": _sz, "append": False, "total_size": _sz}), "")

        fake_guest.run_shell = fake_shell
        res = ops.write_file("/tmp/big.txt", payload, append=False, create_parents=True)
        assert res["bytes_written"] == size_bytes
        assert len(transferred) == 1
        local_tmp, guest_tmp, copied_bytes = transferred[0]
        assert copied_bytes == expected_bytes
        # Local temp file must be deleted after transfer
        assert not local_tmp.exists()
        # Guest staging file must be referenced for move/cleanup
        assert any(guest_tmp in c for c, _ in fake_guest.commands)


def test_record_screen_output_path_restricted_to_videos_dir(fake_guest) -> None:
    import pytest

    from kali_computer_use.guest_ops import GuestOperations

    ops = GuestOperations(fake_guest)
    for bad_path in (
        "/etc/evil.mp4",
        "/tmp/out.mp4",
        "~/../.bashrc",
        "../escape.mp4",
        "sub/../../evil.mp4",
        "not_a_video.sh",
    ):
        with pytest.raises(ValueError):
            ops.record_screen(action="start", output_path=bad_path)

    # Bare filename or relative subdir inside ~/Videos is validated (and guest script verifies realpath)
    import base64

    captured: list[str] = []

    def fake_rec(cmd: str, **kw):
        captured.append(cmd)
        return GuestExecResult(0, '{"recording": true, "pid": 123, "output_path": "/home/kali/Videos/demo.mp4"}', "")

    fake_guest.run_shell = fake_rec
    res = ops.record_screen(action="start", output_path="demo.mp4")
    assert res["recording"] is True
    # Confirm guest Python script enforces realpath strictly inside ~/Videos
    b64_part = captured[0].split("printf '%s' '", 1)[1].split("'", 1)[0]
    py_src = base64.b64decode(b64_part).decode("utf-8")
    assert "os.path.realpath" in py_src and "videos_dir" in py_src


def test_kali_copy_to_host_path_restricted_to_uploads_dir(tmp_config, session_mgr, fake_guest, tmp_path: Path) -> None:
    import os

    session_mgr.state.set_permission_level(3)
    orig_run = fake_guest.run_shell
    fake_guest.run_shell = lambda cmd, **kw: (
        GuestExecResult(0, "/tmp/dest.bin\n", "") if "realpath" in cmd else orig_run(cmd, **kw)
    )
    uploads_dir = tmp_config.data_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    ok_src = uploads_dir / "tool.bin"
    ok_src.write_bytes(b"ok")
    outside_src = tmp_path / "secret.env"
    outside_src.write_bytes(b"SECRET=1")

    srv, _ = build_server(tmp_config, session_manager=session_mgr)
    # Outside uploads dir -> rejected (prevents exfiltrating host files to Kali!)
    for bad_host in (outside_src, tmp_config.state_file, uploads_dir / ".." / "secret.env"):
        res = json.loads(_content(asyncio.run(srv.call_tool(
            "kali_copy_to",
            {"host_path": str(bad_host), "guest_path": "/tmp/dest.bin"},
        )))[0].text)
        msg = res["error"]["message"].lower()
        assert res["ok"] is False and ("uploads" in msg or "protected" in msg)

    # Symlink inside uploads pointing outside -> rejected
    sym = uploads_dir / "sym_out"
    sym_created = False
    try:
        os.symlink(outside_src, sym)
        sym_created = True
    except OSError:
        pass
    if sym_created:
        res_sym = json.loads(_content(asyncio.run(srv.call_tool(
            "kali_copy_to",
            {"host_path": str(sym), "guest_path": "/tmp/dest.bin"},
        )))[0].text)
        assert res_sym["ok"] is False and "uploads" in res_sym["error"]["message"].lower()

    # File strictly inside uploads dir succeeds
    res_ok = json.loads(_content(asyncio.run(srv.call_tool(
        "kali_copy_to",
        {"host_path": str(ok_src), "guest_path": "/tmp/dest.bin"},
    )))[0].text)
    assert res_ok["ok"] is True
