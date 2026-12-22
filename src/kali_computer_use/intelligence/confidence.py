"""Deterministic Bayesian/Log-Odds confidence scoring with transparent explanations."""

from __future__ import annotations

import math


def _sigmoid(x: float) -> float:
    if x >= 0:
        return 1.0 / (1.0 + math.exp(-x))
    e = math.exp(x)
    return e / (1.0 + e)


def compute_confidence_score(
    *,
    tool_count: int,
    repro_ok: bool = False,
    deterministic_proof: bool = False,
    diff_score: float = 0.0,
    evidence_gate_ok: bool = False,
    timing_anomaly_ok: bool = False,
    counter_evidence_count: int = 0,
    prior: float = 0.30,
) -> tuple[float, list[str]]:
    """Return (confidence_0_to_1, explanation_lines)."""
    logit = math.log(prior / (1.0 - prior))
    reasons: list[str] = [f"prior={prior:.2f} (logit={logit:+.2f})"]

    if tool_count >= 1:
        bonus = min(1.8, 0.55 * tool_count)
        logit += bonus
        reasons.append(f"+{bonus:.2f} independent_tools={tool_count}")
    if repro_ok:
        logit += 1.05
        reasons.append("+1.05 fresh_replay_succeeded")
    if deterministic_proof:
        logit += 1.45
        reasons.append("+1.45 deterministic_protocol_proof")
    if diff_score > 0.0:
        db = round(1.2 * min(1.0, diff_score), 2)
        logit += db
        reasons.append(f"+{db:.2f} negative_control_diff={diff_score:.2f}")
    if evidence_gate_ok:
        logit += 0.65
        reasons.append("+0.65 complete_sha256_evidence_gate")
    if timing_anomaly_ok:
        logit += 0.85
        reasons.append("+0.85 temporal_zscore_confirmed")
    if counter_evidence_count > 0:
        pen = round(1.1 * counter_evidence_count, 2)
        logit -= pen
        reasons.append(f"-{pen:.2f} counter_evidence={counter_evidence_count}")

    prob = round(_sigmoid(logit), 4)
    return prob, reasons
