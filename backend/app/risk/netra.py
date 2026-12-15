"""NETRA — behavioural risk engine.

    r = clip(0.50 * A_g + 0.35 * A_p + 0.15 * P_r, 0, 100)

  A_g  global anomaly: Isolation Forest over the population
  A_p  per-identity deviation: RMS z-distance from the identity's own history,
       with per-identity statistics shrunk toward the population (k = 10)
  P_r  deterministic rule points, capped at 60 and rescaled to 0..100

A_g and A_p are mapped to 0..100 by a transform fitted on training data only:
the training median maps to 0 and the scale saturates at three times the
distance from the median to the training 99th percentile.

Advisory only. KAP invariants I1/I2 guarantee that this module's output can
never produce ALLOW or override a policy DENY: it only selects a row of the
decision table for a request that policy has already permitted.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Hashable, Sequence

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    SKLEARN = True
except ImportError:  # rules-and-baseline fallback
    SKLEARN = False

MODEL_VERSION = "netra-v0.2"
FEATURE_ORDER = [
    "hour_z", "day_novelty", "minutes_since_last", "device_novelty", "asn_novelty",
    "failed_auth_24h", "session_age", "stepup_failures_30d", "resources_1h",
    "distinct_sensitivity_1h", "cross_sbu_flag", "denied_ratio_7d",
    "transfers_24h", "sens_delta", "first_time_asset", "grants_24h",
    "role_change_novelty", "risk_ewma",
]
N_FEATURES = len(FEATURE_ORDER)
# risk_ewma is the scorer's own past output; feeding it back in is circular, so
# the learned components never see it.
MODEL_FEATURES = [f for f in FEATURE_ORDER if f != "risk_ewma"]
N_MODEL_FEATURES = len(MODEL_FEATURES)
_MODEL_COLS = [FEATURE_ORDER.index(f) for f in MODEL_FEATURES]

W_GLOBAL = 0.50
W_BASELINE = 0.35
W_RULES = 0.15
RULE_CAP = 60.0
SHRINK_K = 10.0
MIN_TRAIN = 32
POPULATION = "__population__"


@dataclass
class BehaviorFeatures:
    """All values pseudonymous — behavioural metadata only, never PII content."""
    hour_z: float = 0.0                 # z-score of action hour vs identity baseline
    day_novelty: float = 0.0            # 0..1 novelty of weekday
    minutes_since_last: float = 60.0
    device_novelty: float = 0.0         # 0..1 (1 = never-seen device)
    asn_novelty: float = 0.0
    failed_auth_24h: float = 0.0
    session_age: float = 0.0
    stepup_failures_30d: float = 0.0
    resources_1h: float = 1.0
    distinct_sensitivity_1h: float = 1.0
    cross_sbu_flag: float = 0.0
    denied_ratio_7d: float = 0.0
    transfers_24h: float = 0.0
    sens_delta: float = 0.0             # requested sensitivity − identity norm
    first_time_asset: float = 0.0
    grants_24h: float = 0.0             # admin roles only
    role_change_novelty: float = 0.0
    risk_ewma: float = 30.0             # identity's recent risk trend (not a model input)

    def vector(self) -> np.ndarray:
        return np.array([getattr(self, f) for f in FEATURE_ORDER], dtype=np.float64)

    def model_vector(self) -> np.ndarray:
        return np.array([getattr(self, f) for f in MODEL_FEATURES], dtype=np.float64)

    @classmethod
    def from_model_vector(cls, row: Sequence[float]) -> "BehaviorFeatures":
        return cls(**{n: float(v) for n, v in zip(MODEL_FEATURES, row)})


@dataclass
class NetraResult:
    score: int
    top_features: list[dict[str, Any]] = field(default_factory=list)
    model_version: str = MODEL_VERSION
    components: dict[str, float] = field(default_factory=dict)


def to_model_matrix(X: np.ndarray) -> np.ndarray:
    """Accept either the 18-column FEATURE_ORDER layout or the 17-column model layout."""
    X = np.asarray(X, dtype=np.float64)
    if X.ndim == 1:
        X = X.reshape(1, -1)
    if X.shape[1] == N_FEATURES:
        return X[:, _MODEL_COLS]
    if X.shape[1] == N_MODEL_FEATURES:
        return X
    raise ValueError(f"expected {N_FEATURES} or {N_MODEL_FEATURES} feature columns, got {X.shape[1]}")


class TrainFittedScale:
    """Median -> 0; saturates at median + 3 * (q99 - median) -> 100."""

    def fit(self, s: np.ndarray) -> "TrainFittedScale":
        s = np.asarray(s, dtype=np.float64)
        self.med = float(np.median(s))
        self.q99 = float(np.quantile(s, 0.99))
        return self

    def __call__(self, s):
        span = 3.0 * max(self.q99 - self.med, 1e-9)
        return 100.0 * np.clip((np.asarray(s, dtype=np.float64) - self.med) / span, 0.0, 1.0)


class RuleEngine:
    """Deterministic rule points — the P_r component. Always available."""

    def points(self, f: BehaviorFeatures) -> tuple[float, list[dict[str, Any]]]:
        pts = 0.0
        contributions: list[dict[str, Any]] = []

        def add(name: str, pts_add: float, why: str) -> None:
            nonlocal pts
            pts += pts_add
            contributions.append({"feature": name, "contribution": pts_add, "reason": why})

        if f.device_novelty >= 0.99:
            add("device_novelty", 18, "unseen device")
        if f.hour_z >= 2.5:
            add("hour_z", 15, f"off-hours (z={f.hour_z:.1f})")
        if f.failed_auth_24h >= 3:
            add("failed_auth_24h", 15, "3+ failed auths in 24h")
        if f.cross_sbu_flag >= 1:
            add("cross_sbu_flag", 12, "cross-SBU access")
        if f.sens_delta >= 2:
            add("sens_delta", 12, "sensitivity jump ≥2 levels")
        if f.transfers_24h >= 5:
            add("transfers_24h", 10, "transfer burst")
        if f.denied_ratio_7d >= 0.5 and f.resources_1h >= 10:
            add("denied_ratio_7d", 10, "high denial + enumeration pattern")
        if f.grants_24h >= 5:
            add("grants_24h", 8, "grant burst (admin)")
        return min(pts, RULE_CAP), contributions

    def scaled(self, f: BehaviorFeatures) -> float:
        """Rule points on the 0..100 scale used in the hybrid."""
        return self.points(f)[0] / RULE_CAP * 100.0


def rule_points_batch(X: np.ndarray) -> np.ndarray:
    """P_r (0..100) for every row of a feature matrix."""
    Xm = to_model_matrix(X)
    eng = RuleEngine()
    return np.array([eng.scaled(BehaviorFeatures.from_model_vector(r)) for r in Xm])


class IdentityBaselines:
    """Per-identity mean and spread of every model feature, shrunk toward the population.

    mu_u = (n_u * mean_u + k * mean_pop) / (n_u + k)
    sd_u = sqrt((n_u * var_u + k * var_pop) / (n_u + k))

    An identity never seen in training gets the population statistics.
    """

    def __init__(self, shrink_k: float = SHRINK_K):
        self.k = shrink_k
        self.fitted = False

    def fit(self, X: np.ndarray, identities: Sequence[Hashable]) -> "IdentityBaselines":
        X = to_model_matrix(X)
        keys = list(dict.fromkeys(identities))
        self.index = {key: i for i, key in enumerate(keys)}
        uid = np.array([self.index[i] for i in identities])
        n_users = len(keys)
        cnt = np.bincount(uid, minlength=n_users).astype(float)[:, None]
        gm, gv = X.mean(0), X.var(0) + 1e-9
        s1 = np.zeros((n_users, X.shape[1])); s2 = np.zeros_like(s1)
        np.add.at(s1, uid, X); np.add.at(s2, uid, X * X)
        mean_u = np.where(cnt > 0, s1 / np.maximum(cnt, 1), gm)
        var_u = np.where(cnt > 1, s2 / np.maximum(cnt, 1) - mean_u ** 2, gv)
        mu = (cnt * mean_u + self.k * gm) / (cnt + self.k)
        sd = np.sqrt((cnt * np.maximum(var_u, 0) + self.k * gv) / (cnt + self.k))
        # last row = population, used for unseen identities
        self.mu = np.vstack([mu, gm])
        self.sd = np.vstack([sd, np.sqrt(gv)])
        self._pop = n_users
        self.fitted = True
        return self

    def rows(self, identities: Sequence[Hashable]) -> np.ndarray:
        return np.array([self.index.get(i, self._pop) for i in identities])

    def deviation(self, X: np.ndarray, identities: Sequence[Hashable]) -> np.ndarray:
        X = to_model_matrix(X)
        r = self.rows(identities)
        z = np.clip((X - self.mu[r]) / self.sd[r], -6, 6)
        return np.sqrt((z * z).mean(1))


class NetraEngine:
    def __init__(self, contamination: float = 0.02, n_estimators: int = 200,
                 shrink_k: float = SHRINK_K, random_state: int = 42):
        self.model = IsolationForest(
            n_estimators=n_estimators, contamination=contamination,
            random_state=random_state, n_jobs=1,
        ) if SKLEARN else None
        self.baselines = IdentityBaselines(shrink_k)
        self.g_scale: TrainFittedScale | None = None
        self.p_scale: TrainFittedScale | None = None
        self.trained = False
        self.model_version = MODEL_VERSION

    # ── training ──────────────────────────────────────────────────────
    def fit(self, feature_matrix: np.ndarray,
            identities: Sequence[Hashable] | None = None) -> "NetraEngine":
        """Train on sealed, non-flagged audit windows only (training-data hygiene).

        `identities` gives the identity of each row; without it every row is
        treated as one population and A_p reduces to a population z-distance.
        """
        X = to_model_matrix(feature_matrix)
        if len(X) < MIN_TRAIN:
            return self
        ids = list(identities) if identities is not None else [POPULATION] * len(X)
        if len(ids) != len(X):
            raise ValueError("identities must have one entry per row")
        if self.model is not None:
            self.model.fit(X)
            self.g_scale = TrainFittedScale().fit(-self.model.score_samples(X))
        self.baselines.fit(X, ids)
        self.p_scale = TrainFittedScale().fit(self.baselines.deviation(X, ids))
        self.trained = True
        return self

    def update_model(self, new_model: Any, version: str,
                     training_matrix: np.ndarray | None = None) -> None:
        """Atomically hot-swap the Isolation Forest and its version tag.

        Pass the matrix the new forest was trained on so that its 0..100
        transform is refitted; otherwise a fixed legacy calibration is used.
        """
        g_scale = None
        if training_matrix is not None:
            g_scale = TrainFittedScale().fit(-new_model.score_samples(self._forest_input(new_model, training_matrix)))
        self.model, self.g_scale, self.model_version = new_model, g_scale, version
        self.trained = True

    # ── scoring ───────────────────────────────────────────────────────
    @staticmethod
    def _forest_input(model: Any, X: np.ndarray) -> np.ndarray:
        X = np.asarray(X, dtype=np.float64)
        if X.ndim == 1:
            X = X.reshape(1, -1)
        n_in = getattr(model, "n_features_in_", N_MODEL_FEATURES)
        if n_in == X.shape[1]:
            return X
        if n_in == N_MODEL_FEATURES:
            return to_model_matrix(X)
        raise ValueError(f"model expects {n_in} features, got {X.shape[1]}")

    def global_component(self, X: np.ndarray) -> np.ndarray:
        """A_g in 0..100 for each row (X in 18- or 17-column layout)."""
        if self.model is None or not self.trained:
            Xm = to_model_matrix(X)
            return np.minimum(100.0, 10 * np.abs(Xm).mean(1))  # untrained surrogate
        anomaly = -self.model.score_samples(self._forest_input(self.model, X))
        if self.g_scale is not None:
            return self.g_scale(anomaly)
        return 100.0 * np.clip((anomaly - 0.40) / 0.30, 0, 1)  # legacy calibration

    def baseline_component(self, X: np.ndarray,
                           identities: Sequence[Hashable] | None = None) -> np.ndarray:
        """A_p in 0..100 for each row."""
        Xm = to_model_matrix(X)
        if self.baselines.fitted and self.p_scale is not None:
            ids = list(identities) if identities is not None else [POPULATION] * len(Xm)
            return self.p_scale(self.baselines.deviation(Xm, ids))
        # cold start (no training history yet): fixed deviation surrogate
        f = {n: Xm[:, i] for i, n in enumerate(MODEL_FEATURES)}
        return np.minimum(100.0, 30 * (np.abs(f["hour_z"]) + f["device_novelty"] + f["sens_delta"] / 3))

    def components_batch(self, X: np.ndarray, identities: Sequence[Hashable] | None = None):
        """(A_g, A_p, P_r) arrays — the vectorized path used by the evaluation."""
        return self.global_component(X), self.baseline_component(X, identities), rule_points_batch(X)

    @staticmethod
    def hybrid(a_g, a_p, p_r, w=(W_GLOBAL, W_BASELINE, W_RULES)):
        return np.clip(w[0] * np.asarray(a_g) + w[1] * np.asarray(a_p) + w[2] * np.asarray(p_r), 0, 100)

    def score(self, f: BehaviorFeatures, identity: Hashable | None = None) -> NetraResult:
        rule_pts, rule_contribs = RuleEngine().points(f)
        p_r = rule_pts / RULE_CAP * 100.0
        v = f.vector()
        a_g = float(self.global_component(v)[0])
        a_p = float(self.baseline_component(v, None if identity is None else [identity])[0])
        score = int(round(float(self.hybrid(a_g, a_p, p_r))))

        # top-3 explanation features (mandatory)
        contribs = [dict(c, contribution=round(W_RULES * c["contribution"] / RULE_CAP * 100.0, 1))
                    for c in rule_contribs]
        contribs.append({"feature": "global_anomaly", "contribution": round(W_GLOBAL * a_g, 1),
                         "reason": "isolation forest"})
        contribs.append({"feature": "baseline_deviation", "contribution": round(W_BASELINE * a_p, 1),
                         "reason": "vs own history" if identity is not None and self.baselines.fitted
                         else "vs population"})
        contribs.sort(key=lambda c: -abs(c["contribution"]))

        return NetraResult(
            score=score,
            top_features=contribs[:3],
            model_version=self.model_version,
            components={"global": round(a_g, 1), "baseline": round(a_p, 1), "rules": round(p_r, 1)},
        )
