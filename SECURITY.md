# Security & Responsible Use Policy

> [!IMPORTANT]
> **Authorized Testing Only:** `Kali-MCP-Only` is intended strictly for **authorized security assessments, defensive engineering, education, and isolated lab environments** (such as local VirtualBox VMs, HackTheBox, or TryHackMe). Unauthorized scanning or exploitation is prohibited and may violate local laws and GitHub's Acceptable Use Policies.

---

## Supported Versions

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `2.x` (`main`) | Yes | Active maintenance & security fixes |
| `< 2.0` | No | Upgrade to latest `2.x` release |

---

## Built-In Safety Architecture

| Layer | Control | Protection |
| :--- | :--- | :--- |
| **Transport** | Local `stdio` only | No exposed TCP/HTTP listener on host |
| **Scope** | `config/scope.json` + HMAC-SHA256 | Enforces allowed CIDRs, domains, ports, rate limits & time windows |
| **Anti-Evasion** | Command de-obfuscation | Detects hex, decimal, octal, URL-encoded, and inline base64 IPv4 literals |
| **Kernel Isolation** | Optional `nftables` / `ip netns` | Hard egress filtering inside Kali VM via `kali_scope_apply` (Level 4) |
| **Permissions** | Levels 1–4 + `approval_id` | One-time human approval required for destructive/system operations |
| **Emergency Stop** | `kali_emergency_stop` / `emergency_stop.cmd` | Halts automation, releases keys, requires manual reset |
| **Privacy** | `deep_redact` | Scrubs JWTs, Bearer/Basic auth, cookies, API/cloud keys & private keys |
| **Evidence** | SHA-256 chain + `Ed25519` signature | Detects any tampering inside PoC bundles |

---

## Trust Boundary: Host Shell & Approval Store

`Kali-MCP-Only` exposes **no** MCP tools to raise `permission_level`, approve/deny requests, resume from pause, or reset Emergency Stop. In addition, `ControlStateStore` rejects MCP/AI actor identifiers on control mutations, and `kali_copy_from` refuses to overwrite host control files (`state.json`, `scope.json`, `config.json`, `audit.jsonl`, `data/keys/`).

> [!WARNING]
> **Host-shell limitation:** Approvals and permission level live in a local JSON file (`data/state.json`) controlled by the local CLI (`approve.cmd`, `monitor.cmd`, `python -m kali_computer_use level|approve|reset`). If the AI client also has access to a **host shell** running as the **same OS user** as the MCP server, it can invoke those CLI commands or modify `data/state.json` directly and thereby escalate its own level or approve its own requests. Do not grant the same AI client unrestricted host-shell access as the MCP server user; to enforce hard separation, run the MCP server / state file under a separate OS account or restrict file ACLs on `data/state.json` and `config/scope.json`.

---

## Secret & Data Hygiene

- **Never commit:** `config/config.json`, `config/scope.json`, `data/`, `*.pem`, `*.key`, `.env`, SQLite databases, audit logs, or password files.
- Store `KCU_GUEST_PASSWORD` and `KCU_SCOPE_SECRET` in local environment variables or protected host files outside the repository.
- Run `python tools/release_audit.py` before pushing changes.
- Rotate your local `Ed25519` keypair (`data/keys/`) immediately if exposure is suspected.

---

## Reporting a Vulnerability

If you discover a security vulnerability in `Kali-MCP-Only` itself:

1. **Do not** open a public GitHub issue with exploit details.
2. Open a **private GitHub Security Advisory** (Repository → **Security** → **Report a vulnerability**).
3. Include the affected version, component/file path, minimal local reproduction steps, and impact summary.

We aim to acknowledge reports within **72 hours** and coordinate a fix before public disclosure.
