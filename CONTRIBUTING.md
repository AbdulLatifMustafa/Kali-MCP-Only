# Contributing to Kali-MCP-Only

Thank you for helping improve **Kali-MCP-Only**!

---

## Quick Setup for Contributors

```powershell
git clone <your-fork-url>
cd Kali-MCP-Only
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

## Contribution Standards

1. **English-only repository:** Write all code, docstrings, comments, docs, and tests in English.
2. **Zero secrets or personal data:** Never commit `config/config.json`, `config/scope.json`, `data/`, private keys, VM UUIDs, host paths, or real usernames.
3. **Preserve safety invariants:** Do not weaken `ScopeGuard`, Level 4 approval gates, `deep_redact`, the SHA-256 hash chain, or `Ed25519` signature verification.
4. **Favor depth over bloat:** Improve parsers, deterministic proof oracles, calibration, and reliability rather than adding redundant MCP tools.
5. **Test every change:** Add focused unit tests in `tests/` for new logic or bug fixes.

## Checks Before Opening a Pull Request

```powershell
.\.venv\Scripts\python.exe tools\release_audit.py
set PYTHONPATH=%CD%\src
.\.venv\Scripts\pytest.exe -q
```

All pull requests run these same checks automatically via [GitHub Actions CI](.github/workflows/ci.yml).

## Code of Conduct

All contributors are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## Support and Sponsorship

Contributions and sponsorships to support ongoing maintenance can be directed to:

| Channel / Gateway | Address / ID | Network |
| :--- | :--- | :--- |
| **USDT** | `TTRtrJg18D6uDjZvb1SsmmQLiP2LzzB37u` | TRC20 (TRON) |
| **Binance Pay ID** | `457882565` | Binance |
