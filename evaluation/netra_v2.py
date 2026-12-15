"""NETRA scorers used in the evaluation — thin wrapper over the deployed backend.

All scoring code lives in backend/app/risk/netra.py; this module only adapts
its interface to the evaluation scripts, so the paper's numbers come from the
same implementation that the access path runs.

  P_r  deterministic rule points (capped at 60, rescaled to 0..100)
  A_g  global anomaly: Isolation Forest over the population
  A_p  per-identity baseline deviation, shrunk toward the population
  r    hybrid = 0.50*A_g + 0.35*A_p + 0.15*P_r   (reference weights, not tuned)
"""
from __future__ import annotations

import numpy as np

import _paths  # noqa: F401  (adds backend/ to sys.path)
from app.risk.netra import (  # noqa: E402
    MODEL_FEATURES, NetraEngine, TrainFittedScale, W_BASELINE, W_GLOBAL, W_RULES,
    rule_points_batch,
)
from sim import FEATURES  # noqa: E402

assert list(FEATURES) == MODEL_FEATURES, "simulator and backend feature layouts differ"

__all__ = ["Netra", "TrainFittedScale", "rule_points", "W_GLOBAL", "W_BASELINE", "W_RULES"]


def rule_points(X: np.ndarray) -> np.ndarray:
    return rule_points_batch(X)


class Netra:
    def __init__(self, seed: int = 0, n_estimators: int = 200, shrink_k: float = 10.0):
        self.engine = NetraEngine(n_estimators=n_estimators, shrink_k=shrink_k, random_state=seed)

    def fit(self, X: np.ndarray, uid: np.ndarray, n_users: int | None = None) -> "Netra":
        self.engine.fit(X, identities=[int(u) for u in uid])
        return self

    def components(self, X: np.ndarray, uid: np.ndarray):
        return self.engine.components_batch(X, [int(u) for u in uid])

    hybrid = staticmethod(NetraEngine.hybrid)
