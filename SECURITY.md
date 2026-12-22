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
