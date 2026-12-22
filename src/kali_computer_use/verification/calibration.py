"""Statistical Self-Calibration: Brier Score, Expected Calibration Error (ECE) & Temperature Scaling."""

from __future__ import annotations

import math
from typing import Any


def _logit(p: float) -> float:
    pc = max(1e-4, min(1.0 - 1e-4, float(p)))
    return math.log(pc / (1.0 - pc))


def _sigmoid(x: float) -> float:
    if x >= 0:
        return 1.0 / (1.0 + math.exp(-x))
    e = math.exp(x)
    return e / (1.0 + e)


def compute_brier_score(predictions: list[tuple[float, int]]) -> float | None:
    """Compute Brier score over (predicted_prob, actual_outcome_0_or_1) pairs. Lower is better (0.0 = perfect)."""
    if not predictions:
        return None
    return round(sum((float(p) - float(y)) ** 2 for p, y in predictions) / len(predictions), 4)


def compute_ece(predictions: list[tuple[float, int]], bins: int = 5) -> dict[str, Any]:
    """Compute Expected Calibration Error (ECE) and reliability bins."""
    if not predictions:
        return {"ece": None, "bins": [], "sample_count": 0}
    n = len(predictions)
    edges = [i / bins for i in range(bins + 1)]
    out_bins: list[dict[str, Any]] = []
    ece = 0.0
    for i in range(bins):
        lo, hi = edges[i], edges[i + 1]
        bucket = [(p, y) for p, y in predictions if (lo <= p < hi or (i == bins - 1 and p == hi))]
        if not bucket:
            continue
        avg_p = sum(p for p, _ in bucket) / len(bucket)
        avg_y = sum(y for _, y in bucket) / len(bucket)
        ece += (len(bucket) / n) * abs(avg_p - avg_y)
        out_bins.append({
            "range": [round(lo, 2), round(hi, 2)],
            "count": len(bucket),
            "avg_predicted": round(avg_p, 3),
            "avg_actual": round(avg_y, 3),
        })
    return {"ece": round(ece, 4), "bins": out_bins, "sample_count": n}


def fit_temperature(predictions: list[tuple[float, int]]) -> float:
    """Fit a scalar Platt/Temperature parameter T minimizing Brier score via clean grid search."""
    if len(predictions) < 5:
        return 1.0
    best_t = 1.0
    best_loss = float("inf")
    for step in range(4, 31):
        t = step / 10.0  # 0.4 .. 3.0
        loss = sum((_sigmoid(_logit(p) / t) - float(y)) ** 2 for p, y in predictions) / len(predictions)
        if loss < best_loss:
            best_loss = loss
            best_t = t
    return round(best_t, 2)


def apply_temperature(prob: float, temperature: float = 1.0) -> float:
    t = max(0.25, min(float(temperature), 5.0))
    return round(_sigmoid(_logit(prob) / t), 4)
