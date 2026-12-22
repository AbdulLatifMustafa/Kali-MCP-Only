"""Scan-to-scan drift detection (NEW / CHANGED / REMEDIATED / REGRESSED)."""

from __future__ import annotations

from typing import Any


def compute_drift(previous_findings: list[dict[str, Any]], current_fingerprints: set[str]) -> dict[str, Any]:
    """Compare previously known findings in SQLite against current scan fingerprints."""
    new_items: list[dict[str, Any]] = []
    still_open: list[dict[str, Any]] = []
    remediated: list[dict[str, Any]] = []
    regressed: list[dict[str, Any]] = []

    for f in previous_findings:
        fp = f["fingerprint_key"]
        st = f["status"]
        if fp in current_fingerprints:
            if st == "REMEDIATED":
                regressed.append({"finding_id": f["finding_id"], "title": f["title"], "severity": f["severity"]})
            else:
                still_open.append({"finding_id": f["finding_id"], "title": f["title"], "status": st})
        else:
            if st in ("OBSERVED", "REPRODUCED", "VERIFIED"):
                remediated.append({"finding_id": f["finding_id"], "title": f["title"], "severity": f["severity"]})

    known_fps = {f["fingerprint_key"] for f in previous_findings}
    for fp in sorted(current_fingerprints - known_fps):
        new_items.append({"fingerprint_key": fp})

    return {
        "new_count": len(new_items),
        "open_count": len(still_open),
        "remediated_count": len(remediated),
        "regressed_count": len(regressed),
        "new": new_items,
        "still_open": still_open,
        "remediated": remediated,
        "regressed": regressed,
    }
