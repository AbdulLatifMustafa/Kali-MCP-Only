"""Deterministic Proof Engine: Negative Control, Modified Z-Score, Soft-404, State Machine."""

from __future__ import annotations

import statistics
from typing import Any

from ..parsers.curl_parser import normalize_body_for_diff


def _shingles(text: str, k: int = 3) -> set[str]:
    tokens = normalize_body_for_diff(text).split()
    if len(tokens) < k:
        return set(tokens) if tokens else {""}
    return {" ".join(tokens[i : i + k]) for i in range(len(tokens) - k + 1)}


def jaccard_similarity(a: str, b: str, k: int = 3) -> float:
    sa, sb = _shingles(a, k=k), _shingles(b, k=k)
    if not sa and not sb:
        return 1.0
    union = sa | sb
    return len(sa & sb) / len(union) if union else 1.0


def differential_verify(
    *,
    baseline_status: int,
    baseline_body: str,
    probe_status: int,
    probe_body: str,
    control_status: int,
    control_body: str,
    min_diff_score: float = 0.25,
) -> dict[str, Any]:
    """Compare probe against BOTH baseline and benign negative control.

    A probe that matches the benign control is rejected as a false positive!
    """
    sim_pb = jaccard_similarity(probe_body, baseline_body)
    sim_pc = jaccard_similarity(probe_body, control_body)

    len_b = max(1, len(baseline_body))
    len_p = len(probe_body)
    len_diff = min(1.0, abs(len_p - len_b) / max(len_p, len_b))

    status_diff = 1.0 if probe_status != baseline_status else 0.0
    diff_score = round(min(1.0, 0.55 * (1.0 - sim_pb) + 0.25 * len_diff + 0.20 * status_diff), 4)

    control_same_as_probe = (probe_status == control_status) and (sim_pc >= 0.88)
    passed = (not control_same_as_probe) and (diff_score >= min_diff_score)

    return {
        "passed": passed,
        "verdict": "VERIFIED_DIFF" if passed else ("REFUTED_CONTROL_MATCH" if control_same_as_probe else "UNCONFIRMED_LOW_DIFF"),
        "diff_score": diff_score,
        "sim_probe_baseline": round(sim_pb, 4),
        "sim_probe_control": round(sim_pc, 4),
        "control_matched_probe": control_same_as_probe,
        "status_triple": [baseline_status, probe_status, control_status],
    }


def detect_soft_404(random_responses: list[dict[str, Any]], candidate: dict[str, Any]) -> bool:
    """Detect WAF / framework soft-404 pages returning HTTP 200 for nonexistent paths."""
    if not random_responses:
        return False
    cand_status = int(candidate.get("status_code", 0))
    cand_body = str(candidate.get("body_preview", ""))
    for rnd in random_responses:
        if int(rnd.get("status_code", -1)) == cand_status:
            sim = jaccard_similarity(cand_body, str(rnd.get("body_preview", "")))
            if sim >= 0.85:
                return True
    return False


def compute_timing_stats(samples_ms: list[float]) -> dict[str, float]:
    """Robust baseline timing stats using median + MAD (resistant to outlier spikes)."""
    if not samples_ms:
        return {"count": 0, "median_ms": 0.0, "mad_ms": 0.0, "mean_ms": 0.0, "stddev_ms": 0.0}
    med = float(statistics.median(samples_ms))
    abs_devs = [abs(x - med) for x in samples_ms]
    mad = float(statistics.median(abs_devs))
    mean = float(statistics.mean(samples_ms))
    std = float(statistics.stdev(samples_ms)) if len(samples_ms) >= 2 else 0.0
    return {
        "count": len(samples_ms),
        "median_ms": round(med, 2),
        "mad_ms": round(mad, 2),
        "mean_ms": round(mean, 2),
        "stddev_ms": round(std, 2),
    }


def modified_z_score(value_ms: float, median_ms: float, mad_ms: float) -> float:
    """Iglewicz-Hoaglin Modified Z-Score (threshold >= 3.5 indicates true outlier)."""
    denom = mad_ms if mad_ms > 0.5 else max(1.0, median_ms * 0.05)
    return round(0.6745 * (value_ms - median_ms) / denom, 3)


def verify_timing_anomaly(
    baseline_samples_ms: list[float],
    probe_samples_ms: list[float],
    z_threshold: float = 3.5,
    min_abs_delta_ms: float = 1500.0,
) -> dict[str, Any]:
    """Require at least 2 anomalous probes to rule out transient network jitter."""
    st = compute_timing_stats(baseline_samples_ms)
    zscores = [modified_z_score(p, st["median_ms"], st["mad_ms"]) for p in probe_samples_ms]
    hits = [
        (p, z)
        for p, z in zip(probe_samples_ms, zscores)
        if z >= z_threshold and (p - st["median_ms"]) >= min_abs_delta_ms
    ]
    return {
        "passed": len(hits) >= 2,
        "anomalous_hits": len(hits),
        "required_hits": 2,
        "baseline": st,
        "probe_zscores": zscores,
    }


def evaluate_evidence_gate(
    *,
    has_request: bool,
    has_response: bool,
    has_repro_command: bool,
    has_sha256_chain: bool,
    requires_visual: bool = False,
    has_visual: bool = False,
) -> tuple[bool, list[str]]:
    """Enforce mandatory evidence completeness before promoting to VERIFIED."""
    missing: list[str] = []
    if not has_request:
        missing.append("raw_request")
    if not has_response:
        missing.append("raw_response")
    if not has_repro_command:
        missing.append("repro_command")
    if not has_sha256_chain:
        missing.append("evidence_sha256_chain")
    if requires_visual and not has_visual:
        missing.append("visual_proof")
    return len(missing) == 0, missing


def transition_state(
    *,
    tool_count: int,
    repro_ok: bool,
    diff_passed: bool | None,
    evidence_gate_ok: bool,
    deterministic_proof: bool = False,
    counter_evidence_count: int = 0,
) -> str:
    """Deterministic Evidence Confidence State Machine."""
    if diff_passed is False and not deterministic_proof:
        return "REFUTED"
    if counter_evidence_count >= 2 and not deterministic_proof:
        return "REFUTED"
    if repro_ok and evidence_gate_ok and (deterministic_proof or (diff_passed is True and tool_count >= 2)):
        return "VERIFIED"
    if repro_ok:
        return "REPRODUCED"
    if tool_count >= 1:
        return "OBSERVED"
    return "HYPOTHESIS"
