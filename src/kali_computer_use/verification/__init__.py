"""Deterministic proof-driven verification, calibration & modern web oracles package."""

from .calibration import apply_temperature, compute_brier_score, compute_ece, fit_temperature
from .oracles import build_headless_cookie_oracle_script, evaluate_auth_idor_matrix, make_oob_nonce, verify_oob_hits
from .proof_engine import (
    compute_timing_stats,
    detect_soft_404,
    differential_verify,
    evaluate_evidence_gate,
    jaccard_similarity,
    modified_z_score,
    transition_state,
    verify_timing_anomaly,
)

__all__ = [
    "jaccard_similarity",
    "differential_verify",
    "detect_soft_404",
    "compute_timing_stats",
    "modified_z_score",
    "verify_timing_anomaly",
    "evaluate_evidence_gate",
    "transition_state",
    "compute_brier_score",
    "compute_ece",
    "fit_temperature",
    "apply_temperature",
    "evaluate_auth_idor_matrix",
    "make_oob_nonce",
    "verify_oob_hits",
    "build_headless_cookie_oracle_script",
]
