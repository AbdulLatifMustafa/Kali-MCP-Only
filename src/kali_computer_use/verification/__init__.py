"""Deterministic proof-driven verification, calibration & modern web oracles package."""

from .calibration import (
    apply_temperature,
    compute_brier_score,
    compute_ece,
    fit_temperature,
)
from .oracles import (
    build_headless_cookie_oracle_script,
    evaluate_auth_idor_matrix,
    make_oob_nonce,
    verify_oob_hits,
)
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
    "apply_temperature",
    "build_headless_cookie_oracle_script",
    "compute_brier_score",
    "compute_ece",
    "compute_timing_stats",
    "detect_soft_404",
    "differential_verify",
    "evaluate_auth_idor_matrix",
    "evaluate_evidence_gate",
    "fit_temperature",
    "jaccard_similarity",
    "make_oob_nonce",
    "modified_z_score",
    "transition_state",
    "verify_oob_hits",
    "verify_timing_anomaly",
]
