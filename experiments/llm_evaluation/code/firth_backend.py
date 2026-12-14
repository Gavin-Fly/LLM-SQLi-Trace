"""Dependency-free Firth logistic fit for one predictor plus intercept.

This deliberately narrow implementation supports only the preregistered
primary model ``failure ~ score_0p1``. It solves Firth's adjusted score using
Newton steps with penalized-likelihood step halving. Confidence intervals are
payload-group percentile bootstrap intervals, as frozen by the eval design.
"""

from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass
from typing import Iterable, Sequence


@dataclass(frozen=True)
class FirthFit:
    intercept: float
    beta: float
    penalized_loglik: float
    iterations: int
    converged: bool


def _prob(eta: float) -> float:
    if eta >= 0:
        z = math.exp(-min(eta, 700.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(eta, -700.0))
    return z / (1.0 + z)


def _log1pexp(value: float) -> float:
    return value + math.log1p(math.exp(-value)) if value > 0 else math.log1p(math.exp(value))


def _state(x: Sequence[float], y: Sequence[int], b0: float, b1: float):
    probs = [_prob(b0 + b1 * value) for value in x]
    weights = [max(p * (1.0 - p), 1e-12) for p in probs]
    i00 = sum(weights)
    i01 = sum(w * value for w, value in zip(weights, x))
    i11 = sum(w * value * value for w, value in zip(weights, x))
    det = i00 * i11 - i01 * i01
    if not math.isfinite(det) or det <= 1e-14:
        raise ValueError("singular information matrix (predictor has insufficient variation)")
    inv00, inv01, inv11 = i11 / det, -i01 / det, i00 / det
    hats = [w * (inv00 + 2.0 * inv01 * value + inv11 * value * value)
            for w, value in zip(weights, x)]
    adjusted = [obs - p + h * (0.5 - p) for obs, p, h in zip(y, probs, hats)]
    u0 = sum(adjusted)
    u1 = sum(a * value for a, value in zip(adjusted, x))
    loglik = sum(obs * (b0 + b1 * value) - _log1pexp(b0 + b1 * value)
                 for obs, value in zip(y, x))
    penalized = loglik + 0.5 * math.log(det)
    return penalized, u0, u1, inv00, inv01, inv11


def fit_firth_one_predictor(
    x: Sequence[float], y: Sequence[int], *, max_iter: int = 200,
    score_tol: float = 1e-9, step_tol: float = 1e-9, max_step: float = 5.0,
) -> FirthFit:
    if len(x) != len(y) or len(x) < 3:
        raise ValueError("x/y must have equal length >= 3")
    xf = [float(value) for value in x]
    yi = [int(value) for value in y]
    if any(value not in (0, 1) for value in yi):
        raise ValueError("y must be binary")
    if max(xf) == min(xf):
        raise ValueError("predictor has zero variance")

    b0 = b1 = 0.0
    current = _state(xf, yi, b0, b1)[0]
    for iteration in range(1, max_iter + 1):
        pll, u0, u1, inv00, inv01, inv11 = _state(xf, yi, b0, b1)
        d0 = inv00 * u0 + inv01 * u1
        d1 = inv01 * u0 + inv11 * u1
        scale = max(1.0, abs(d0) / max_step, abs(d1) / max_step)
        d0, d1 = d0 / scale, d1 / scale
        accepted = False
        for _ in range(30):
            candidate0, candidate1 = b0 + d0, b1 + d1
            candidate = _state(xf, yi, candidate0, candidate1)[0]
            if candidate >= pll - 1e-12:
                accepted = True
                break
            d0 *= 0.5
            d1 *= 0.5
        if not accepted:
            return FirthFit(b0, b1, current, iteration, False)
        b0, b1, current = candidate0, candidate1, candidate
        if max(abs(u0), abs(u1)) < score_tol and max(abs(d0), abs(d1)) < step_tol:
            return FirthFit(b0, b1, current, iteration, True)
    return FirthFit(b0, b1, current, max_iter, False)


def _percentile(values: Sequence[float], q: float) -> float:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("cannot calculate percentile of empty values")
    position = (len(ordered) - 1) * q
    lower = int(math.floor(position)); upper = int(math.ceil(position))
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] * (1.0 - fraction) + ordered[upper] * fraction


def cluster_bootstrap_beta(
    rows: Iterable[tuple[float, int, str]], *, replicates: int = 5000, seed: int = 20260924,
) -> dict:
    grouped: dict[str, list[tuple[float, int]]] = {}
    for x, y, cluster in rows:
        grouped.setdefault(str(cluster), []).append((float(x), int(y)))
    cluster_ids = sorted(grouped)
    if len(cluster_ids) < 2:
        raise ValueError("cluster bootstrap requires at least two payload groups")
    rng = random.Random(seed)
    betas: list[float] = []
    failures = CounterLike()
    for _ in range(replicates):
        sample = [rng.choice(cluster_ids) for _ in cluster_ids]
        expanded = [item for cid in sample for item in grouped[cid]]
        x = [item[0] for item in expanded]; y = [item[1] for item in expanded]
        if len(set(y)) < 2 or max(x) == min(x):
            failures.add("degenerate_resample")
            continue
        try:
            fit = fit_firth_one_predictor(x, y)
        except ValueError:
            failures.add("fit_error")
            continue
        if not fit.converged or not math.isfinite(fit.beta):
            failures.add("nonconverged")
            continue
        betas.append(fit.beta)
    valid_fraction = len(betas) / replicates if replicates else 0.0
    return {
        "replicates_requested": replicates,
        "replicates_valid": len(betas),
        "valid_fraction": valid_fraction,
        "failures": failures.data,
        "beta_ci_95": ([_percentile(betas, 0.025), _percentile(betas, 0.975)] if betas else None),
        "status": "ok" if valid_fraction >= 0.95 else "insufficient_valid_bootstraps",
        "seed": seed,
    }


class CounterLike:
    def __init__(self):
        self.data: dict[str, int] = {}

    def add(self, key: str) -> None:
        self.data[key] = self.data.get(key, 0) + 1


def stable_seed(base_seed: int, label: str) -> int:
    digest = hashlib.sha256(label.encode("utf-8")).digest()
    return (base_seed + int.from_bytes(digest[:4], "big")) % (2**32)
