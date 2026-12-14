"""
rexdr - Control Assurance
risk.py - FAIR-style quantitative risk engine

Author  : Rayyan Umair
Date    : 2026-12-08
Purpose : Estimates annualised loss as a range, never a single number.
          Threat event frequency, vulnerability (the chance a threat event
          becomes a loss event) and loss magnitude are each a calibrated
          three-point estimate (min, most likely, max) sampled from a PERT
          distribution. Loss events per year are Poisson; each event draws
          its own magnitude. The run is seeded from the risk id, so the
          same inputs always reproduce the same figures in front of an
          auditor. Every input is returned with every result.
Contact : rayyanxumair@gmail.com
GitHub  : github.com/rayyan-umair/rexdr

"A range you can defend beats a number you cannot."

--- Part of the REXDR v2 platform. ---
"""

# -- Standard Library --------------------------------------------------------
import hashlib
import math
import random
from typing import Any

# ============================================================================

# Default three-point estimates by test family, used when a control failure
# opens a risk automatically. They are deliberately conservative starting
# points and are shown as "default" in the UI until someone edits them.
TEMPLATES: dict[str, dict[str, Any]] = {
    "TST-VM":  {"scenario": "Exploitation of an unpatched, internet-reachable or internal service",
                "tef": [1, 4, 12], "vuln": [0.15, 0.35, 0.7], "lm": [40_000, 250_000, 2_500_000]},
    "TST-AM":  {"scenario": "Compromise through an unmanaged or unknown asset",
                "tef": [0.5, 2, 6], "vuln": [0.1, 0.3, 0.6], "lm": [25_000, 150_000, 1_500_000]},
    "TST-LG":  {"scenario": "Undetected intrusion during a logging gap",
                "tef": [0.5, 2, 8], "vuln": [0.2, 0.4, 0.8], "lm": [50_000, 400_000, 4_000_000]},
    "TST-NM":  {"scenario": "Undetected network intrusion in an unmonitored zone",
                "tef": [0.5, 2, 6], "vuln": [0.2, 0.4, 0.75], "lm": [50_000, 300_000, 3_000_000]},
    "TST-DET": {"scenario": "Attack missed while detection engines were down",
                "tef": [1, 3, 10], "vuln": [0.2, 0.45, 0.8], "lm": [50_000, 350_000, 3_500_000]},
    "TST-IAM": {"scenario": "Privilege abuse through an unreviewed group change",
                "tef": [0.5, 2, 6], "vuln": [0.1, 0.25, 0.5], "lm": [75_000, 500_000, 5_000_000]},
    "TST-IR":  {"scenario": "Incident escalates because containment was not decided in time",
                "tef": [1, 3, 8], "vuln": [0.1, 0.3, 0.6], "lm": [100_000, 600_000, 6_000_000]},
    "TST-CLD": {"scenario": "Cloud account compromise through a control gap",
                "tef": [1, 3, 10], "vuln": [0.1, 0.3, 0.6], "lm": [60_000, 400_000, 4_000_000]},
    "TST-TI":  {"scenario": "Known malicious infrastructure missed due to stale intelligence",
                "tef": [1, 4, 12], "vuln": [0.05, 0.15, 0.35], "lm": [20_000, 120_000, 1_200_000]},
    "TST-PLT": {"scenario": "Loss of evidential integrity or platform access control",
                "tef": [0.2, 1, 3], "vuln": [0.1, 0.3, 0.6], "lm": [30_000, 200_000, 1_000_000]},
    "VAL":     {"scenario": "Attack technique goes undetected because the detection does not fire",
                "tef": [1, 3, 10], "vuln": [0.15, 0.35, 0.7], "lm": [50_000, 300_000, 3_000_000]},
}


def template_for(test_id: str) -> dict[str, Any]:
    for prefix, template in TEMPLATES.items():
        if test_id.startswith(prefix):
            return template
    return TEMPLATES["TST-DET"]


def _pert(rng: random.Random, low: float, mode: float, high: float, lamb: float = 4.0) -> float:
    if high <= low:
        return low
    mode = min(max(mode, low), high)
    alpha = 1 + lamb * (mode - low) / (high - low)
    beta = 1 + lamb * (high - mode) / (high - low)
    return low + rng.betavariate(alpha, beta) * (high - low)


def _poisson(rng: random.Random, lam: float) -> int:
    if lam <= 0:
        return 0
    if lam > 30:  # normal approximation keeps large frequencies fast
        return max(0, int(round(rng.gauss(lam, math.sqrt(lam)))))
    threshold, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= threshold:
            return k
        k += 1


def _percentile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        return 0.0
    idx = (len(sorted_values) - 1) * q
    lo, hi = math.floor(idx), math.ceil(idx)
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (idx - lo)


def validate_inputs(inputs: dict[str, Any]) -> list[str]:
    problems = []
    for key in ("tef", "vuln", "lm"):
        values = inputs.get(key)
        if not isinstance(values, (list, tuple)) or len(values) != 3:
            problems.append(f"{key} needs three values: min, most likely, max")
            continue
        low, mode, high = (float(v) for v in values)
        if not low <= mode <= high:
            problems.append(f"{key} must satisfy min <= most likely <= max")
        if low < 0:
            problems.append(f"{key} cannot be negative")
        if key == "vuln" and high > 1:
            problems.append("vuln is a probability and must be between 0 and 1")
    return problems


def simulate(risk_id: str, inputs: dict[str, Any], iterations: int = 20_000, bins: int = 24) -> dict[str, Any]:
    """Run the Monte Carlo and return percentiles, exceedance points and a histogram."""
    problems = validate_inputs(inputs)
    if problems:
        raise ValueError("; ".join(problems))
    seed = int(hashlib.sha256(f"{risk_id}|{inputs}".encode()).hexdigest()[:16], 16)
    rng = random.Random(seed)
    tef, vuln, lm = inputs["tef"], inputs["vuln"], inputs["lm"]
    losses = []
    for _ in range(iterations):
        lef = _pert(rng, *tef) * _pert(rng, *vuln)
        events = _poisson(rng, lef)
        losses.append(sum(_pert(rng, *lm) for _ in range(events)))
    losses.sort()

    top = _percentile(losses, 0.99) or 1.0
    width = top / bins
    histogram = [0] * bins
    for value in losses:
        histogram[min(int(value / width), bins - 1)] += 1

    return {
        "iterations": iterations,
        "seed": seed,
        "mean": round(sum(losses) / iterations, 2),
        "p10": round(_percentile(losses, 0.10), 2),
        "p50": round(_percentile(losses, 0.50), 2),
        "p90": round(_percentile(losses, 0.90), 2),
        "p95": round(_percentile(losses, 0.95), 2),
        "prob_any_loss": round(sum(1 for v in losses if v > 0) / iterations, 4),
        "exceedance": [{"loss": round(_percentile(losses, q), 2), "probability": round(1 - q, 2)}
                       for q in (0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99)],
        "histogram": [{"from": round(i * width, 2), "to": round((i + 1) * width, 2), "count": c}
                      for i, c in enumerate(histogram)],
        "inputs": inputs,
    }


def qualitative(p50: float, prob_any_loss: float) -> tuple[int, int]:
    """Map simulation output onto a 5x5 likelihood/impact grid for heat maps."""
    likelihood = 1 + sum(prob_any_loss >= t for t in (0.1, 0.3, 0.5, 0.75))
    impact = 1 + sum(p50 >= t for t in (10_000, 100_000, 500_000, 2_000_000))
    return likelihood, impact


def scale_magnitude(base_lm: list[float], asset_values: list[float]) -> list[float]:
    """
    Raise the loss-magnitude estimate when the affected assets carry a
    customer-entered value larger than the template's most-likely loss.
    """
    if not asset_values:
        return base_lm
    total = sum(asset_values)
    low, mode, high = base_lm
    if total <= mode:
        return base_lm
    return [low, total, max(high, total * 4)]


def portfolio(risks: list[dict[str, Any]], iterations: int = 10_000) -> dict[str, float]:
    """
    Annual loss across all open risks, simulated jointly. Percentiles do not
    add - the sum of every risk's 90th percentile is far worse than the
    register's 90th percentile - so the total is its own simulation, summing
    each risk's loss within the same simulated year.
    """
    usable = [r for r in risks if (r.get("fair_inputs") or {}).get("tef")]
    if not usable:
        return {"p10": 0.0, "p50": 0.0, "p90": 0.0, "mean": 0.0}
    rng = random.Random(int(hashlib.sha256("|".join(sorted(r["risk_id"] for r in usable)).encode()).hexdigest()[:16], 16))
    totals = []
    for _ in range(iterations):
        year = 0.0
        for r in usable:
            inputs = r["fair_inputs"]
            events = _poisson(rng, _pert(rng, *inputs["tef"]) * _pert(rng, *inputs["vuln"]))
            year += sum(_pert(rng, *inputs["lm"]) for _ in range(events))
        totals.append(year)
    totals.sort()
    return {"p10": round(_percentile(totals, 0.10), 2), "p50": round(_percentile(totals, 0.50), 2),
            "p90": round(_percentile(totals, 0.90), 2), "mean": round(sum(totals) / iterations, 2)}
