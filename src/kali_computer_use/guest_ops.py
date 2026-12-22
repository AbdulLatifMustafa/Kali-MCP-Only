"""First-class guest operations: filesystem, processes, system info, network, and services."""

from __future__ import annotations

import base64
import json
import logging
import os
import secrets
import shlex
import tempfile
from typing import Any

from .guest_bridge import GuestBridge


class GuestOperations:
    """Structured Kali Linux system, filesystem, process, and network helpers via GuestBridge."""

    def __init__(self, guest: GuestBridge) -> None:
        self.guest = guest

    def _run_json(self, script: str, timeout_sec: float = 20.0, with_gui_env: bool = False) -> dict[str, Any]:
        res = self.guest.run_shell(script, timeout_sec=timeout_sec, with_gui_env=with_gui_env)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or res.stdout.strip() or f"Exit code {res.returncode}")
        out = res.stdout.strip()
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return {"raw": out}

    def resolve_path(self, path: str) -> str:
        """Resolve ~, relative paths, and symlinks inside Kali (read-only)."""
        py = "import os, sys; print(os.path.realpath(os.path.expanduser(sys.argv[1])))"
        b64 = base64.b64encode(py.encode("utf-8")).decode("ascii")
        cmd = f"python3 -c \"$(printf '%s' '{b64}' | base64 -d)\" {shlex.quote(path)}"
        res = self.guest.run_shell(cmd, timeout_sec=10.0)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or res.stdout.strip() or f"resolve_path exit {res.returncode}")
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        if not lines:
            raise RuntimeError(f"resolve_path returned empty output for {path!r}")
        return lines[-1]

    def list_directory(self, path: str = "~", show_hidden: bool = False) -> dict[str, Any]:
        py = (
            "import json, os, stat, sys\n"
            "p = os.path.expanduser(sys.argv[1])\n"
            "hidden = sys.argv[2] == '1'\n"
            "if not os.path.exists(p): raise SystemExit(f'Path not found: {p}')\n"
            "if not os.path.isdir(p): raise SystemExit(f'Not a directory: {p}')\n"
            "items = []\n"
            "for name in sorted(os.listdir(p)):\n"
            "    if not hidden and name.startswith('.'): continue\n"
            "    full = os.path.join(p, name)\n"
            "    try:\n"
            "        st = os.lstat(full)\n"
            "        kind = 'dir' if stat.S_ISDIR(st.st_mode) else ('symlink' if stat.S_ISLNK(st.st_mode) else 'file')\n"
            "        items.append({'name': name, 'type': kind, 'size': st.st_size, 'mode': oct(stat.S_IMODE(st.st_mode)), 'mtime': int(st.st_mtime)})\n"
            "    except OSError as e:\n"
            "        items.append({'name': name, 'error': str(e)})\n"
            "print(json.dumps({'path': os.path.abspath(p), 'count': len(items), 'entries': items[:500]}))\n"
        )
        b64 = base64.b64encode(py.encode("utf-8")).decode("ascii")
        cmd = f"python3 -c \"$(printf '%s' '{b64}' | base64 -d)\" {shlex.quote(path)} {'1' if show_hidden else '0'}"
        return self._run_json(cmd)

    def read_file(
        self,
        path: str,
        start_line: int = 1,
        end_line: int | None = None,
        max_bytes: int = 131072,
    ) -> dict[str, Any]:
        py = (
            "import json, os, sys\n"
            "p = os.path.expanduser(sys.argv[1])\n"
            "start = max(1, int(sys.argv[2]))\n"
            "end = int(sys.argv[3]) if sys.argv[3] else None\n"
            "max_b = max(1024, min(int(sys.argv[4]), 1048576))\n"
            "if not os.path.isfile(p): raise SystemExit(f'File not found: {p}')\n"
            "size = os.path.getsize(p)\n"
            "with open(p, 'r', encoding='utf-8', errors='replace') as fh:\n"
            "    lines = fh.readlines()\n"
            "total = len(lines)\n"
            "sliced = lines[start-1:end] if end else lines[start-1:]\n"
            "text = ''.join(sliced)\n"
            "truncated = len(text.encode('utf-8')) > max_b\n"
            "if truncated: text = text.encode('utf-8')[:max_b].decode('utf-8', errors='ignore')\n"
            "print(json.dumps({'path': os.path.abspath(p), 'size': size, 'total_lines': total, 'start_line': start, 'end_line': end or total, 'truncated': truncated, 'content': text}))\n"
        )
        b64 = base64.b64encode(py.encode("utf-8")).decode("ascii")
        end_arg = str(end_line) if end_line is not None else ""
        cmd = f"python3 -c \"$(printf '%s' '{b64}' | base64 -d)\" {shlex.quote(path)} {int(start_line)} {shlex.quote(end_arg)} {int(max_bytes)}"
        return self._run_json(cmd)

    def write_file(self, path: str, content: str, append: bool = False, create_parents: bool = True) -> dict[str, Any]:
        """Write text safely via a short-lived local temp file + copy_to (never on command line)."""
        data = content.encode("utf-8")
        stage_guest = f"/tmp/.kcu_write_{secrets.token_hex(8)}"
        fd, local_tmp = tempfile.mkstemp(prefix="kcu_wf_")
        try:
            try:
                os.chmod(local_tmp, 0o600)
            except OSError as exc:
                logging.getLogger(__name__).debug("chmod 0o600 skipped on temp write file: %s", exc)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            self.guest.copy_to(local_tmp, stage_guest)
            py = (
                "import json, os, shutil, sys\n"
                "src, p = sys.argv[1], os.path.expanduser(sys.argv[2])\n"
                "append = sys.argv[3] == '1'\n"
                "mkp = sys.argv[4] == '1'\n"
                "try:\n"
                "    if mkp:\n"
                "        parent = os.path.dirname(os.path.abspath(p))\n"
                "        if parent: os.makedirs(parent, exist_ok=True)\n"
                "    size = os.path.getsize(src)\n"
                "    if append:\n"
                "        with open(src, 'rb') as rf, open(p, 'ab') as wf:\n"
                "            shutil.copyfileobj(rf, wf)\n"
                "    else:\n"
                "        shutil.copyfile(src, p)\n"
                "    print(json.dumps({'path': os.path.abspath(p), 'bytes_written': size, 'append': append, 'total_size': os.path.getsize(p)}))\n"
                "finally:\n"
                "    try:\n"
                "        os.remove(src)\n"
                "    except OSError:\n"
                "        pass\n"
            )
            py_b64 = base64.b64encode(py.encode("utf-8")).decode("ascii")
            cmd = (
                f"python3 -c \"$(printf '%s' '{py_b64}' | base64 -d)\" "
                f"{shlex.quote(stage_guest)} {shlex.quote(path)} "
                f"{'1' if append else '0'} {'1' if create_parents else '0'}"
            )
            return self._run_json(cmd)
        finally:
            try:
                os.remove(local_tmp)
            except OSError as exc:
                logging.getLogger(__name__).debug("Failed removing temp write file %s: %s", local_tmp, exc)

    def search_files(self, path: str, pattern: str, max_results: int = 100, content_search: bool = False) -> dict[str, Any]:
        limit = max(1, min(int(max_results), 500))
        q_path = shlex.quote(path)
        q_pat = shlex.quote(pattern)
        if content_search:
            cmd = f"grep -rnI --max-count=5 -- {q_pat} {q_path} 2>/dev/null | head -n {limit}"
        else:
            cmd = f"find {q_path} -iname {q_pat} 2>/dev/null | head -n {limit}"
        res = self.guest.run_shell(cmd, timeout_sec=30.0)
        lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
        return {"path": path, "pattern": pattern, "content_search": content_search, "count": len(lines), "matches": lines}

    def file_info(self, path: str) -> dict[str, Any]:
        py = (
            "import hashlib, json, os, stat, sys\n"
            "p = os.path.expanduser(sys.argv[1])\n"
            "if not os.path.exists(p): raise SystemExit(f'Path not found: {p}')\n"
            "st = os.lstat(p)\n"
            "info = {'path': os.path.abspath(p), 'exists': True, 'size': st.st_size, 'mode': oct(stat.S_IMODE(st.st_mode)), "
            "'uid': st.st_uid, 'gid': st.st_gid, 'mtime': int(st.st_mtime), "
            "'type': 'dir' if stat.S_ISDIR(st.st_mode) else ('symlink' if stat.S_ISLNK(st.st_mode) else 'file')}\n"
            "if info['type'] == 'file' and st.st_size <= 20*1024*1024:\n"
            "    h = hashlib.sha256()\n"
            "    with open(p, 'rb') as fh:\n"
            "        for chunk in iter(lambda: fh.read(65536), b''): h.update(chunk)\n"
            "    info['sha256'] = h.hexdigest()\n"
            "print(json.dumps(info))\n"
        )
        b64 = base64.b64encode(py.encode("utf-8")).decode("ascii")
        return self._run_json(f"python3 -c \"$(printf '%s' '{b64}' | base64 -d)\" {shlex.quote(path)}")

    def get_system_info(self) -> dict[str, Any]:
        cmd = (
            "echo '=== HOSTNAME ==='; hostname; "
            "echo '=== USER ==='; id; "
            "echo '=== OS ==='; cat /etc/os-release 2>/dev/null | head -n 6; "
            "echo '=== KERNEL ==='; uname -a; "
            "echo '=== UPTIME ==='; uptime; "
            "echo '=== CPU ==='; nproc; lscpu 2>/dev/null | grep -E 'Model name|Architecture' | head -n 4; "
            "echo '=== MEMORY ==='; free -h; "
            "echo '=== DISK ==='; df -h / /home 2>/dev/null | uniq; "
            "echo '=== DESKTOP ==='; echo \"DISPLAY=$DISPLAY XDG=$XDG_CURRENT_DESKTOP\""
        )
        res = self.guest.run_shell(cmd, timeout_sec=15.0, with_gui_env=True)
        return {"returncode": res.returncode, "output": res.stdout.strip(), "stderr": res.stderr.strip()}

    def list_processes(self, filter_text: str | None = None, limit: int = 50) -> dict[str, Any]:
        limit = max(1, min(int(limit), 300))
        if filter_text:
            cmd = f"ps aux --sort=-%mem | head -n 1; ps aux --sort=-%mem | grep -i -- {shlex.quote(filter_text)} | grep -v grep | head -n {limit}"
        else:
            cmd = f"ps aux --sort=-%mem | head -n {limit + 1}"
        res = self.guest.run_shell(cmd, timeout_sec=15.0)
        lines = res.stdout.splitlines()
        return {"count": max(0, len(lines) - 1), "processes": lines}

    def network_info(self) -> dict[str, Any]:
        cmd = (
            "echo '=== ADDRESSES ==='; ip -brief addr; "
            "echo '=== ROUTES ==='; ip route; "
            "echo '=== DNS ==='; grep -v '^#' /etc/resolv.conf 2>/dev/null || true; "
            "echo '=== LISTENING ==='; ss -tulpn 2>/dev/null | head -n 50 || true"
        )
        res = self.guest.run_shell(cmd, timeout_sec=15.0)
        return {"returncode": res.returncode, "output": res.stdout.strip(), "stderr": res.stderr.strip()}

    def service_status(self, service_name: str) -> dict[str, Any]:
        name = service_name.strip()
        if not name:
            raise ValueError("service_name cannot be empty")
        cmd = f"systemctl status --no-pager --lines=20 -- {shlex.quote(name)}"
        res = self.guest.run_shell(cmd, timeout_sec=15.0)
        return {
            "service": name,
            "active": res.returncode == 0,
            "returncode": res.returncode,
            "output": res.stdout.strip(),
            "stderr": res.stderr.strip(),
        }

    def copy_from(
        self,
        guest_path: str,
        host_path: str,
        timeout_sec: float | None = None,
        recursive: bool = False,
    ) -> dict[str, Any]:
        return self.guest.copy_from(
            guest_path,
            host_path,
            timeout_sec=timeout_sec,
            recursive=recursive,
        )

    def copy_to(
        self,
        host_path: str,
        guest_path: str,
        timeout_sec: float | None = None,
        recursive: bool = False,
    ) -> dict[str, Any]:
        return self.guest.copy_to(
            host_path,
            guest_path,
            timeout_sec=timeout_sec,
            recursive=recursive,
        )

    def record_screen(
        self,
        action: str = "status",
        output_path: str | None = None,
        framerate: int = 25,
        crf: int = 22,
        draw_mouse: bool = True,
        display: str | None = None,
    ) -> dict[str, Any]:
        """Start, stop, or inspect an FFmpeg x11grab screen recording inside Kali."""
        act = action.strip().lower()
        if act not in {"start", "stop", "status"}:
            raise ValueError("action must be 'start', 'stop', or 'status'")

        if output_path is not None and output_path.strip():
            raw_out = output_path.strip().replace("\\", "/")
            if "\x00" in raw_out or raw_out.startswith(("/", "~")) or ":" in raw_out:
                raise ValueError("record_screen output_path must be a relative .mp4 path inside ~/Videos")
            if ".." in raw_out.split("/"):
                raise ValueError("record_screen output_path must not contain '..'")
            if not raw_out.lower().endswith(".mp4"):
                raise ValueError("record_screen output_path must end with .mp4")
            out_arg = raw_out
        else:
            out_arg = ""

        fps = max(5, min(int(framerate), 60))
        crf_val = max(14, min(int(crf), 35))
        py = (
            "import json, os, signal, subprocess, time\n"
            "act, out_arg, fps, crf, draw_mouse, disp_arg = (\n"
            "    __import__('sys').argv[1], __import__('sys').argv[2],\n"
            "    int(__import__('sys').argv[3]), int(__import__('sys').argv[4]),\n"
            "    __import__('sys').argv[5] == '1', __import__('sys').argv[6],\n"
            ")\n"
            "state_file = os.path.expanduser('~/.cache/kcu_screen_rec.json')\n"
            "def load_state():\n"
            "    try:\n"
            "        return json.load(open(state_file))\n"
            "    except Exception:\n"
            "        return None\n"
            "def is_alive(pid):\n"
            "    if not pid: return False\n"
            "    try:\n"
            "        os.kill(int(pid), 0); return True\n"
            "    except OSError:\n"
            "        return False\n"
            "def probe(path):\n"
            "    if not path or not os.path.isfile(path): return {}\n"
            "    info = {'size_bytes': os.path.getsize(path)}\n"
            "    p = subprocess.run(['ffprobe','-v','error','-show_entries','format=duration','-show_entries','stream=width,height,codec_name,r_frame_rate','-of','default=noprint_wrappers=1',path], capture_output=True, text=True)\n"
            "    if p.returncode == 0:\n"
            "        for ln in p.stdout.splitlines():\n"
            "            if '=' in ln:\n"
            "                k, v = ln.split('=', 1); info[k.strip()] = v.strip()\n"
            "    return info\n"
            "st = load_state()\n"
            "alive = bool(st and is_alive(st.get('pid')))\n"
            "if act == 'status':\n"
            "    if alive:\n"
            "        print(json.dumps({'recording': True, 'pid': st['pid'], 'output_path': st['output_path'], 'elapsed_sec': round(time.time() - st['started_at'], 2), 'size_bytes': os.path.getsize(st['output_path']) if os.path.isfile(st['output_path']) else 0}))\n"
            "    else:\n"
            "        last_path = st.get('output_path') if st else None\n"
            "        print(json.dumps({'recording': False, 'last_output_path': last_path, 'last_info': probe(last_path) if last_path else {}}))\n"
            "elif act == 'start':\n"
            "    if alive:\n"
            "        raise SystemExit(f\"Recording already active (pid={st['pid']}, path={st['output_path']})\")\n"
            "    disp = disp_arg or os.environ.get('DISPLAY', ':0')\n"
            "    env = os.environ.copy(); env['DISPLAY'] = disp\n"
            "    dim = subprocess.run(['xdpyinfo'], env=env, capture_output=True, text=True).stdout\n"
            "    w, h = 1280, 720\n"
            "    for ln in dim.splitlines():\n"
            "        if 'dimensions:' in ln:\n"
            "            tok = ln.split('dimensions:')[1].strip().split()[0]\n"
            "            if 'x' in tok:\n"
            "                rw, rh = tok.split('x', 1)\n"
            "                w, h = int(rw) - int(rw) % 2, int(rh) - int(rh) % 2\n"
            "            break\n"
            "    videos_dir = os.path.realpath(os.path.expanduser('~/Videos'))\n"
            "    os.makedirs(videos_dir, exist_ok=True)\n"
            "    if out_arg:\n"
            "        if os.path.isabs(out_arg) or out_arg.startswith('~') or '..' in out_arg.replace('\\\\', '/').split('/') or not out_arg.lower().endswith('.mp4'):\n"
            "            raise SystemExit('output_path must be a relative .mp4 path inside ~/Videos')\n"
            "        out_p = os.path.realpath(os.path.join(videos_dir, out_arg))\n"
            "        if os.path.commonpath([videos_dir, out_p]) != videos_dir or out_p == videos_dir:\n"
            "            raise SystemExit('output_path escapes ~/Videos')\n"
            "    else:\n"
            "        out_p = os.path.join(videos_dir, f'kcu_recording_{time.strftime(\"%Y%m%d_%H%M%S\")}.mp4')\n"
            "    os.makedirs(os.path.dirname(os.path.abspath(out_p)), exist_ok=True)\n"
            "    os.makedirs(os.path.dirname(state_file), exist_ok=True)\n"
            "    cmd = ['ffmpeg','-y','-f','x11grab','-draw_mouse','1' if draw_mouse else '0','-video_size',f'{w}x{h}','-framerate',str(fps),'-i',disp,'-c:v','libx264','-preset','ultrafast','-crf',str(crf),'-pix_fmt','yuv420p','-movflags','+faststart',out_p]\n"
            "    log_f = open('/tmp/kcu_ffmpeg_rec.log', 'wb')\n"
            "    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=log_f, stdin=subprocess.DEVNULL, start_new_session=True)\n"
            "    time.sleep(0.6)\n"
            "    if proc.poll() is not None:\n"
            "        err = open('/tmp/kcu_ffmpeg_rec.log', 'r', errors='replace').read()[-500:]\n"
            "        raise SystemExit(f'FFmpeg exited early ({proc.returncode}): {err}')\n"
            "    rec = {'pid': proc.pid, 'output_path': os.path.abspath(out_p), 'started_at': time.time(), 'resolution': f'{w}x{h}', 'framerate': fps, 'display': disp}\n"
            "    json.dump(rec, open(state_file, 'w'))\n"
            "    print(json.dumps({'recording': True, **rec}))\n"
            "elif act == 'stop':\n"
            "    if not alive:\n"
            "        last_path = st.get('output_path') if st else None\n"
            "        print(json.dumps({'recording': False, 'was_active': False, 'output_path': last_path, **probe(last_path)}))\n"
            "    else:\n"
            "        pid = int(st['pid'])\n"
            "        out_p = st['output_path']\n"
            "        os.kill(pid, signal.SIGINT)\n"
            "        deadline = time.time() + 10.0\n"
            "        while time.time() < deadline and is_alive(pid):\n"
            "            time.sleep(0.2)\n"
            "        if is_alive(pid):\n"
            "            os.kill(pid, signal.SIGTERM)\n"
            "            time.sleep(0.5)\n"
            "        elapsed = round(time.time() - st['started_at'], 2)\n"
            "        st['stopped_at'] = time.time()\n"
            "        json.dump(st, open(state_file, 'w'))\n"
            "        print(json.dumps({'recording': False, 'was_active': True, 'pid': pid, 'output_path': out_p, 'elapsed_sec': elapsed, **probe(out_p)}))\n"
        )
        b64 = base64.b64encode(py.encode("utf-8")).decode("ascii")
        disp_arg = display or ""
        cmd = (
            f"python3 -c \"$(printf '%s' '{b64}' | base64 -d)\" "
            f"{shlex.quote(act)} {shlex.quote(out_arg)} {fps} {crf_val} "
            f"{'1' if draw_mouse else '0'} {shlex.quote(disp_arg)}"
        )
        return self._run_json(cmd, timeout_sec=25.0, with_gui_env=True)
