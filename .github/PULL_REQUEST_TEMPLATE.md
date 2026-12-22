## Summary
<!-- Briefly describe what changed and why. -->

## Type of Change
- [ ] Bug fix
- [ ] Parser / Oracle / Proof Engine improvement
- [ ] Documentation / Templates
- [ ] Safety / ScopeGuard hardening
- [ ] Refactor / Tests

## Checklist
- [ ] All code, docs, and comments are in English
- [ ] No secrets, keys, `config.json`, `scope.json`, `data/`, or personal paths included
- [ ] Safety invariants preserved (`ScopeGuard`, Level 4 gates, `deep_redact`, SHA-256 / Ed25519)
- [ ] `python tools/release_audit.py` passes
- [ ] `pytest -q` passes
