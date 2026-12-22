"""Modern Web Verification Oracles: Cross-User Auth/IDOR Matrix, Local OOB Nonce & Browser Cookie Check."""

from __future__ import annotations

import secrets
from typing import Any, Callable

from .proof_engine import jaccard_similarity


def evaluate_auth_idor_matrix(
    *,
    owner_status: int,
    owner_body: str,
    other_user_status: int,
    other_user_body: str,
    unauth_status: int,
    unauth_body: str,
    min_owner_similarity: float = 0.72,
) -> dict[str, Any]:
    """Deterministic Cross-User Authorization / IDOR oracle.

    Compares:
      1) Owner -> Own Resource (positive baseline)
      2) User B -> Owner's Resource (IDOR probe)
      3) Unauthenticated -> Owner's Resource (auth bypass / negative control)
    """
    sim_other_owner = jaccard_similarity(other_user_body, owner_body)
    sim_unauth_owner = jaccard_similarity(unauth_body, owner_body)

    broken_auth = (
        owner_status == 200
        and unauth_status == 200
        and sim_unauth_owner >= min_owner_similarity
    )
    idor_confirmed = (
        owner_status == 200
        and other_user_status == 200
        and sim_other_owner >= min_owner_similarity
        and not broken_auth
    )

    if broken_auth:
        verdict = "VERIFIED_UNAUTHENTICATED_ACCESS"
    elif idor_confirmed:
        verdict = "VERIFIED_IDOR_BOLA"
    else:
        verdict = "NOT_REPRODUCED_ACCESS_CONTROLLED"

    return {
        "vulnerable": broken_auth or idor_confirmed,
        "verdict": verdict,
        "statuses": {"owner": owner_status, "other_user": other_user_status, "unauth": unauth_status},
        "sim_other_to_owner": round(sim_other_owner, 4),
        "sim_unauth_to_owner": round(sim_unauth_owner, 4),
    }


def make_oob_nonce(prefix: str = "kcuoob") -> dict[str, str]:
    """Generate a cryptographically random local-lab OOB callback nonce."""
    token = secrets.token_hex(8)
    marker = f"{prefix}_{token}"
    return {"token": token, "marker": marker, "local_path": f"/oob/{marker}"}


def verify_oob_hits(marker: str, received_paths: list[str]) -> dict[str, Any]:
    """Confirm whether an isolated local OOB callback listener observed the exact nonce."""
    matched = [p for p in received_paths if marker in p]
    return {
        "confirmed": len(matched) > 0,
        "marker": marker,
        "hit_count": len(matched),
        "matched_paths": matched[:5],
    }


def build_headless_cookie_oracle_script(url: str) -> str:
    """Return a safe Python snippet using Playwright (if installed in Kali) to prove document.cookie exposure."""
    return (
        "import json, sys\n"
        "try:\n"
        "    from playwright.sync_api import sync_playwright\n"
        "except ImportError:\n"
        "    print(json.dumps({'available': False, 'reason': 'playwright_not_installed'}))\n"
        "    raise SystemExit(0)\n"
        f"url = {url!r}\n"
        "with sync_playwright() as p:\n"
        "    b = p.chromium.launch(headless=True)\n"
        "    page = b.new_page()\n"
        "    page.goto(url, wait_until='domcontentloaded', timeout=10000)\n"
        "    doc_cookie = page.evaluate('() => document.cookie')\n"
        "    http_cookies = page.context.cookies()\n"
        "    b.close()\n"
        "print(json.dumps({'available': True, 'url': url, 'js_readable_cookie_present': bool(doc_cookie), "
        "'js_cookie_names': [c.split('=',1)[0].strip() for c in doc_cookie.split(';') if '=' in c], "
        "'cookies_total': len(http_cookies)}))\n"
    )
