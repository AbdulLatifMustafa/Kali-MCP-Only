# Changelog

All notable changes to **Kali-MCP-Only** are documented here.

## [3.0.0] - 2026-12-22
### Changed
- **Modular inheritance architecture:** Split monolithic `mcp_server.py` (1,646 lines → 64 lines) into 4 clean `BaseToolRegistrar` subclasses under `toolsets/` (`DesktopToolset`, `SystemToolset`, `WorkflowToolset`, `SecurityToolset`).
- **Base abstractions (`core/base.py`):** Added `BaseToolRegistrar`, `BaseParser` (with fault-tolerant `safe_parse`), and `BaseSQLiteRepository` (`tx()`, `fetch_all()`, `fetch_one()`, `execute()`).
- **Shared utilities & cleanup (`core/helpers.py`):** Centralized hashing, canonical JSON, URL parsing, clamping, `safe_unlink`, `cleanup_stale_files`, and `@ttl_lru_memo` caching.
- **Database maintenance:** `SecurityDB` now inherits `BaseSQLiteRepository` and exposes `prune_old_observations()` and `vacuum()` without touching `evidence_chain`.
- **Parser registry:** Added `NmapParser`, `CurlParser`, `WhatWebParser`, `NiktoParser`, `RobotsParser`, and `PARSER_REGISTRY`.

## [2.3.0] - 2026-12-22
### Added
- Anti-evasion `ScopeGuard` decoding (hex, decimal, octal, URL-encoded, inline base64 IPv4) and `ip netns` + `nftables` wrapper generation.
- Deep pre-output secret redactor (`security/redactor.py`).
- `Ed25519` asymmetric signing for `PROOF_CHAIN.json` (`evidence/signer.py`).
- `Brier Score`, `ECE`, and `Temperature Scaling` calibration (`verification/calibration.py`).
- Modern web verification oracles (`verification/oracles.py`): Auth/IDOR matrix, local OOB nonce, headless cookie oracle snippet.
- GitHub release files: `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, CI workflow, Issue/PR templates, `setup.ps1`, and `tools/release_audit.py`.

## [2.2.0] - 2026-12-22
### Added
- AI-learning memory (`ai_lessons`), live tool telemetry (`tool_metrics`), and 5-role `EngineeringTeamEngine` (`kali_learn_feedback`, `kali_team_status`, `kali_team_run`).
- Converted entire repository to English-only.

## [2.1.0] - 2026-12-22
### Added
- `ToolAdvisor` with 58-tool engineering catalog, live Kali CLI discovery, workflow recommendations, and situation briefs.

## [2.0.0] - 2026-12-22
### Added
- `ScopeGuard`, structured parsers, SQLite WAL database with SHA-256 hash chain, deterministic Proof Engine, Attack Graph, Drift Detection, Sigma/Suricata generator, PoC bundler, and offline MD/HTML/JSON reports.

## [1.4.0] - 2026-12-22
### Added
- Standalone `Kali-MCP-Only` server, smart `auto` live ANSI CMD monitor (`start_mcp_server.cmd` / `monitor.cmd`), true guest exit code recovery, binary `copy_from`/`copy_to`, `record_screen`, `run_batch`, and precision Level 4 filters.
