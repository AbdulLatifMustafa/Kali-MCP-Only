<div align="center">

# Kali-MCP-Only

**Proof-Driven Cybersecurity & Zero-SSH VirtualBox Control MCP Server**

[![License: MIT](https://img.shields.io/badge/License-MIT-a855f7.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](pyproject.toml)
[![MCP Tools](https://img.shields.io/badge/MCP%20Tools-58-22d3ee.svg)](#tool-categories)
[![Zero-LLM Core](https://img.shields.io/badge/Core-Zero--LLM%20Verified-4ade80.svg)](#architecture)
[![Security Policy](https://img.shields.io/badge/Security-Responsible%20Use-fbbf24.svg)](SECURITY.md)

[Quickstart](#quickstart) • [Architecture](#architecture) • [Safety Model](#permission-levels--safety) • [CLI](#zero-llm-cli-reference) • [Support](#support-and-sponsorship)

</div>

> [!IMPORTANT]
> **Authorized Testing Only:** `Kali-MCP-Only` is designed strictly for authorized security assessments, defensive engineering, education, and isolated lab VMs (such as local VirtualBox labs, HackTheBox, or TryHackMe). Never scan, probe, or automate actions against any target without explicit, written permission from the asset owner. Read [SECURITY.md](SECURITY.md) before use.

---

## Why Kali-MCP-Only?

Most AI pentesting bridges only wrap raw shell commands over SSH and trust whatever text the scanner returns. **Kali-MCP-Only** operates directly through **VirtualBox GuestControl** (zero SSH, zero VM network changes), enforces cryptographic scope boundaries, parses outputs into clean JSON, and **never promotes a finding to `VERIFIED` without deterministic proof**.

| Capability | What It Gives You |
| :--- | :--- |
| **Zero-SSH VM Control** | Full GUI, mouse, Unicode keyboard, window management, filesystem, process, network, and service control via `VBoxManage` + `GuestControl`. |
| **Hard Scope Guard** | `config/scope.json` with HMAC-SHA256 signing (when `KCU_SCOPE_SECRET` is set), time windows, allowed CIDRs/domains/ports, and mandatory **read-only verification** of root-managed guest `nftables` rules (`sudo -n /usr/sbin/nft list table inet kcu_scope`) before every command/scan with no caching. Fails closed unless `policy drop` and the `comment "kcu-<sha256[:16]>"` tag matching the current rendered rules are present; `kali_scope_apply` is disabled (applying rules is a human root step). **External DNS (port 53) is blocked by default** unless `allowed_dns_resolvers` is set; concrete `allowed_domains` are enforced via `allowed_domain_ips` (or resolver IPs). Command regex/target parsing (incl. `ssh`, `dig`, IPv6, bare hostnames, hex/dec/oct/URL/base64, fail-closed on unparsed network targets) is a **best-effort pre-filter only — not the security boundary**. Optional `ip netns` script is available via `scope netns`. |
| **Structured Parsers** | Normalized JSON parsers for `nmap` (XML/text), `curl` (headers, cookies, security headers, Shannon entropy), `whatweb`, `nikto`, and `robots.txt`. |
| **Proof-Driven Verification** | State machine (`HYPOTHESIS → OBSERVED → REPRODUCED → VERIFIED / REFUTED / REMEDIATED / INCONCLUSIVE`), Negative Control (Jaccard k-shingles), Soft-404 filtering, Modified Z-Score (`MAD`), and real Evidence Gate (captures outgoing request from `curl -v` / `nmap` command and verifies the SHA-256 hash chain before allowing `VERIFIED`). Unhealthy responses (`0`, `429`, `5xx`) or missing/non-comparable baselines return `INCONCLUSIVE` without mutating stored state; `cookie_missing_flags` retests require the cookie to be present with secure flags (absence returns `INCONCLUSIVE`); `nmap` findings verify from structured `host`/`port`. **Known beta limitation:** a WAF/block page returning HTTP `200` with missing security headers is not yet distinguished from the original baseline body. |
| **Cryptographic Evidence** | SQLite WAL database (14 tables) with tamper-evident **SHA-256 hash chains** and **Ed25519 asymmetric signatures** on every PoC bundle. |
| **Zero-LLM Inference** | Bayesian Log-Odds confidence scoring with **Brier Score / ECE / Temperature Calibration**, Attack Graph correlation, Composite Risk Score, Drift deltas, and offline CWE/OWASP/MITRE + **Sigma & Suricata** rule generation. |
| **AI-Learning Team** | Full 58-tool engineering catalog, live Kali CLI discovery, tool reliability telemetry, persistent lessons (`kali_learn_feedback`), and 5-role `kali_team_run` orchestration. |
| **Live CMD Monitor** | Smart `start_mcp_server.cmd` opens a colorized live ANSI monitor & CLI when double-clicked, or pure MCP `stdio` when launched by an AI client. |
| **Media & Binary Transfer** | `kali_copy_from` / `kali_copy_to` with SHA-256 checks, `kali_record_screen` (`x11grab` MP4), and fast single-round-trip `kali_run_batch`. |

---

## Architecture

```mermaid
flowchart LR
    AI["AI Client (Claude / Cursor / Antigravity)"] <-->|"MCP stdio (58 tools)"| MCP["Kali-MCP-Only Server"]
    CLI["Human Operator (monitor.cmd / CLI)"] <--> MCP
    MCP --> SG["Hard Scope Guard\n(scope.json + nftables / netns)"]
    SG --> VBOX["VirtualBox GuestControl\n(Kali Linux VM — No SSH)"]
    VBOX --> PARSE["Structured Parsers\n(nmap / curl / whatweb / nikto / robots)"]
    PARSE --> DB["SQLite WAL DB\n(14 tables + Hash Chain)"]
    DB --> VER["Proof Engine\n(Negative Control + Z-Score + Calibration)"]
    VER --> INF["Inference & Team Engine\n(Attack Graph + Drift + AI Lessons)"]
    INF --> POC["Signed PoC Bundle\n(Ed25519 + Sigma + Suricata + MD/HTML)"]
```

---

## Quickstart

### Prerequisites
- **Windows 10/11** with **Python 3.10+** on `PATH`
- **Oracle VirtualBox** with a **Kali Linux VM** and **VirtualBox Guest Additions** installed

### 1. Run One-Click Setup
```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```
This creates an isolated `.venv`, installs minimal dependencies (`mcp`, `pillow`, `pydantic`, `cryptography`, `pywin32`), initializes `config/config.json` and `config/scope.json` from templates, generates your local `Ed25519` keypair under `data/keys/`, and runs the unit tests.

### 2. Configure Credentials Securely
Never store passwords inside committed files. Use a local environment variable or a protected password file outside the repository:
```powershell
$env:KCU_GUEST_PASSWORD = "<your_vm_password>"
# Optional: enforce HMAC signature verification on config/scope.json
$env:KCU_SCOPE_SECRET = "<your_random_scope_secret>"
```

### 3. Install Root-Managed `nftables` Scope in Kali (Least Privilege)
Do **not** run the MCP guest bridge as a user in the `sudo` group. Export rules as UTF-8 LF on Windows (PowerShell 5.1 `>` writes UTF-16, which `nft` cannot parse):
```powershell
$env:PYTHONPATH='src'
$rules = .\.venv\Scripts\python.exe -m kali_computer_use scope rules
[IO.File]::WriteAllText("$PWD\kcu_scope.nft", ($rules -join "`n") + "`n")
```
Copy `kcu_scope.nft` to Kali, then apply it as **root** and grant a dedicated unprivileged `kcu-agent` user read-only inspection only (`kali_scope_apply` is intentionally disabled):
```bash
sudo adduser kcu-agent          # do NOT add to the sudo group
sudo install -D -m 600 -o root kcu_scope.nft /etc/kcu/scope.nft

sudo tee /etc/systemd/system/kcu-scope.service >/dev/null <<'EOF'
[Unit]
Description=KCU egress scope
Before=network-pre.target
Wants=network-pre.target
After=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/kcu/scope.nft

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl enable --now kcu-scope

echo 'kcu-agent ALL=(root) NOPASSWD: /usr/sbin/nft list table inet kcu_scope' | sudo tee /etc/sudoers.d/kcu-scope
sudo chmod 440 /etc/sudoers.d/kcu-scope && sudo visudo -c
```
If you also need GUI/desktop control, log `kcu-agent` into the Kali desktop session. Whenever `config/scope.json` changes, re-export `kcu_scope.nft` and reload `kcu-scope.service` as root so the `kcu-<sha256[:16]>` reject-rule comment matches.

### 4. Connect Your AI Client
Copy a template from [`examples/mcp-configs/`](examples/mcp-configs/) and replace `<PATH_TO_REPO>`:
- [`claude_desktop_config.example.json`](examples/mcp-configs/claude_desktop_config.example.json)
- [`cursor_mcp.example.json`](examples/mcp-configs/cursor_mcp.example.json)
- [`antigravity_mcp.example.json`](examples/mcp-configs/antigravity_mcp.example.json)

### 5. Launch the Live Monitor & CLI
Double-click **`start_mcp_server.cmd`** (or run `monitor.cmd`).
- When **double-clicked**, it opens the live ANSI monitor displaying every AI ↔ MCP call, redacted parameters, response preview, errors, and approval prompts.
- When **spawned by an AI client**, it automatically switches to pure MCP `stdio` mode.

**Interactive hotkeys inside the monitor:** `[A]` Approve/Deny • `[L]` Level (1–4) • `[S]` Status • `[P]` Pause/Resume • `[E]` E-Stop • `[R]` Reset • `[C]` Clear • `[H]` Help • `[Q]` Quit

---

## Tool Categories

`Kali-MCP-Only` exposes **58 focused MCP tools** with exact permission boundaries:

- **Visual & Media (8):** `kali_screenshot`, `kali_get_screen_info`, `kali_get_active_window`, `kali_list_windows`, `kali_wait_for_screen_change`, `kali_visual_inspect`, `kali_verify_action`, `kali_record_screen`
- **Input & Windows (11):** mouse move/click/double-click/scroll/drag, ASCII & Unicode `kali_type_text`, `kali_press_key`, `kali_hotkey`, open/focus/close windows
- **Session & Safety (4):** `kali_session_status`, `kali_session_reconnect`, `kali_get_audit_log`, `kali_emergency_stop`
- **Filesystem & Transfer (7):** list, read, write, search, stat/SHA-256, binary `kali_copy_from`, `kali_copy_to`
- **System, Network & Batch (6):** system info, processes, network info, systemd status, scoped `kali_execute_command`, `kali_run_batch`
- **Tasks, Recovery & Evidence (8):** persistent task planner, safe recovery, immutable SHA-256 evidence manager
- **Security Verification Engine (8):** `kali_scope_status`, `kali_scope_apply`, `kali_parsed_scan`, `kali_verify_finding`, `kali_finding_list`, `kali_attack_graph`, `kali_retest_finding`, `kali_export_report`
- **Tool Intelligence & Team (6):** `kali_tool_catalog`, `kali_recommend_tools`, `kali_engineering_brief`, `kali_learn_feedback`, `kali_team_status`, `kali_team_run`

---

## Permission Levels & Safety

| Level | Name | Behavior | Examples |
| :---: | :--- | :--- | :--- |
| **1** | Read Only | Auto-approved | Screenshots, logs, scope status, findings, reports, `kali_emergency_stop` |
| **2** | Desktop Interaction | Auto-approved at ≥ L2 (non-terminal windows only) | Left-click/scroll/move, window focus, keyboard/middle-or-right-click **only** when active window is verified non-terminal |
| **3** | Standard Execution | Auto-approved at ≥ L3 | Small **read-only command allowlist** (`ls`, `whoami`, `cat`, `grep`, `systemctl status`, `nft list`, etc.), parsed scans, verification, screen recording |
| **4** | Sensitive / Irreversible | **Always requires one-time `approval_id` bound to SHA-256 of canonical full params** | Any command outside the read-only allowlist (`rm`, `find`, `xargs`, `python -c`, `cp`, `truncate`, shell chaining/redirection, etc.), keyboard/paste input when focused window is a terminal or unidentified, `/etc` writes, `kali_scope_apply` |

> [!WARNING]
> **Host-shell trust boundary:** Control state and approvals live in `data/state.json`. The MCP server exposes no tools to raise levels, approve requests, resume pause, or reset Emergency Stop, and `kali_copy_from` blocks overwriting control files. However, if the AI client also has access to a local **host shell** running as the same OS user, it could invoke the CLI (`approve.cmd`, `python -m kali_computer_use level|approve`) or edit `data/state.json` directly. Enforce OS-level user separation or file ACLs if host-shell access is granted.

---

## Zero-LLM CLI Reference

<details>
<summary><b>Click to expand standalone CLI commands (no AI client required)</b></summary>

```powershell
set PYTHONPATH=%CD%\src

# Scope & Isolation
.\.venv\Scripts\python.exe -m kali_computer_use scope status
.\.venv\Scripts\python.exe -m kali_computer_use scope rules
.\.venv\Scripts\python.exe -m kali_computer_use scope netns

# Tool Intelligence & Situation Brief
.\.venv\Scripts\python.exe -m kali_computer_use tools
.\.venv\Scripts\python.exe -m kali_computer_use guide "scan authorized web target" --target http://127.0.0.1:8080
.\.venv\Scripts\python.exe -m kali_computer_use brief

# Full 5-Role Engineering Team & Verification
.\.venv\Scripts\python.exe -m kali_computer_use team-run --goal "assess local lab" --target http://127.0.0.1:8080 --verify-top-n 2 --format html
.\.venv\Scripts\python.exe -m kali_computer_use team-status
.\.venv\Scripts\python.exe -m kali_computer_use scan --target http://127.0.0.1:8080
.\.venv\Scripts\python.exe -m kali_computer_use findings
.\.venv\Scripts\python.exe -m kali_computer_use verify <finding_id>
.\.venv\Scripts\python.exe -m kali_computer_use retest <finding_id>
.\.venv\Scripts\python.exe -m kali_computer_use graph

# Calibration, Integrity & Reporting
.\.venv\Scripts\python.exe -m kali_computer_use calibrate
.\.venv\Scripts\python.exe -m kali_computer_use audit-chain
.\.venv\Scripts\python.exe -m kali_computer_use report --format html

# Safety & Approvals
.\.venv\Scripts\python.exe -m kali_computer_use approvals
.\.venv\Scripts\python.exe -m kali_computer_use approve <approval_id>
.\.venv\Scripts\python.exe -m kali_computer_use deny <approval_id>
.\.venv\Scripts\python.exe -m kali_computer_use estop
.\.venv\Scripts\python.exe -m kali_computer_use reset
```

</details>

---

## Development & Verification

```powershell
.\.venv\Scripts\python.exe tools\release_audit.py
set PYTHONPATH=%CD%\src
.\.venv\Scripts\pytest.exe -q
```

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## Support and Sponsorship

Contributions and sponsorships to support ongoing maintenance can be directed to:

| Channel / Gateway | Address / ID | Network |
| :--- | :--- | :--- |
| **USDT** | `TTRtrJg18D6uDjZvb1SsmmQLiP2LzzB37u` | TRC20 (TRON) |
| **Binance Pay ID** | `457882565` | Binance |

> [!TIP]
> Voluntary sponsorships help fund documentation, parser coverage, security testing, and long-term maintenance. Please double-check the network (`TRC20 (TRON)`) before sending USDT.

---

## License

Released under the [MIT License](LICENSE).
