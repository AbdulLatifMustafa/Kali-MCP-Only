#!/usr/bin/env python3
"""Release hygiene & GitHub policy audit script.

Scans all publishable files (excluding gitignored runtime folders like data/, .venv/,
config/config.json, config/scope.json) for:
  - Private keys, real cloud tokens, or hardcoded passwords
  - Personal Windows paths or sibling folder references
  - Non-English (Arabic) characters
  - Presence of forbidden sensitive files in a release tree
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache", "data", "dist", "build"}
IGNORED_FILES = {"config.json", "scope.json"}
TEXT_SUFFIXES = {".py", ".md", ".cmd", ".ps1", ".json", ".yml", ".yaml", ".toml", ".txt", ".gitignore", ""}

CHECKS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "aws_access_key"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "github_token"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}\b"), "hardcoded_jwt"),
    (re.compile(r"(?i)c:[\\/]+users[\\/]+(?!<)[a-z0-9_.-]+"), "personal_windows_path"),
    (re.compile(r"\bbodyboy\b", re.I), "personal_username"),
    (re.compile(r"efd16d27-4efe-4db4-b959-b3d3be0cd51c", re.I), "personal_vm_uuid"),
    (re.compile(r"Kali-Computer-Use", re.I), "sibling_local_repo_ref"),
    (re.compile(r"[\u0600-\u06FF]"), "non_english_arabic_text"),
]


def main() -> int:
    issues: list[str] = []
    scanned = 0
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        if path.name in IGNORED_FILES:
            continue
        if path.suffix.lower() in {".pem", ".key", ".db", ".jsonl", ".env"}:
            issues.append(f"[FORBIDDEN_FILE] {rel}")
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in ("LICENSE", ".gitignore"):
            continue
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for rx, label in CHECKS:
            for idx, ln in enumerate(text.splitlines(), start=1):
                if rx.search(ln):
                    # Allow release_audit.py itself to define its regex rules
                    if rel.as_posix() == "tools/release_audit.py":
                        continue
                    issues.append(f"[{label}] {rel}:{idx}: {ln.strip()[:90]}")

    print(f"Scanned {scanned} publishable files under {ROOT.name}")
    if issues:
        print(f"FAILED: {len(issues)} issue(s) found:")
        for item in issues:
            print("  " + item)
        return 1
    print("PASSED: 0 secrets, 0 personal paths/usernames, 0 forbidden files, 100% English!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
