"""KAP-with-NETRA adapter: feeds the risk engine's score into KAP stage 3.

The API's /assets/* endpoints use this so every decision is risk-scored with
explanations (FR-6.1). BehaviorFeatures are derived from the audit stream.
"""
from __future__ import annotations

import time
from collections import deque
from typing import Deque

from app.policy.kap import Context, Decision, Identity, KAPEngine, OpClass, Resource, RiskResult
from app.risk.netra import BehaviorFeatures, NetraEngine


class AuditFeatureExtractor:
    """Derives BehaviorFeatures from the recent event stream for an actor."""

    def __init__(self, window_seconds: int = 86400):
        self.window = window_seconds
        # per-actor hour history for baseline z-score (demo: last 200 hours)
        self._hours: dict[str, Deque[float]] = {}
        self._devices: dict[str, set] = {}
        self._failed_auth: dict[str, Deque[float]] = {}
        self._transfers: dict[str, Deque[float]] = {}
        self._sens_touched: dict[str, Deque[float]] = {}
        self._cross_sbu: dict[str, Deque[float]] = {}
        self._grants: dict[str, Deque[float]] = {}

    def observe_auth(self, actor: str, success: bool, device: str = "default",
                     sbu: int = 0) -> None:
        now = time.time()
        if success:
            self._hours.setdefault(actor, deque(maxlen=200)).append(time.localtime(now).tm_hour)
            self._devices.setdefault(actor, set()).add(device)
        else:
            self._failed_auth.setdefault(actor, deque(maxlen=100)).append(now)

    def observe_action(self, actor: str, action: str, sensitivity: int,
                       cross_sbu: bool = False) -> None:
        now = time.time()
        if "transfer" in action:
            self._transfers.setdefault(actor, deque(maxlen=100)).append(now)
        if "grant" in action or "role" in action:
            self._grants.setdefault(actor, deque(maxlen=100)).append(now)
        if sensitivity:
            self._sens_touched.setdefault(actor, deque(maxlen=100)).append(float(sensitivity))
        if cross_sbu:
            self._cross_sbu.setdefault(actor, deque(maxlen=50)).append(now)

    def features(self, actor: str, current_sensitivity: int = 0) -> BehaviorFeatures:
        now = time.time()
        hours = list(self._hours.get(actor, []))
        hour_z = 0.0
        if hours:
            import math

            mean = sum(hours) / len(hours)
            var = sum((h - mean) ** 2 for h in hours) / max(1, len(hours) - 1)
            sd = math.sqrt(var) if var > 0 else 1.0
            # circular distance for hours (23 vs 0 are close)
            cur = float(time.localtime(now).tm_hour)
            diff = min(abs(cur - mean), 24 - abs(cur - mean))
            hour_z = diff / sd

        devices = self._devices.get(actor, set())
        device_novelty = 0.0 if devices else 1.0  # first-ever device = novel

        failed = [t for t in self._failed_auth.get(actor, []) if now - t < 86400]
        transfers = [t for t in self._transfers.get(actor, []) if now - t < 86400]
        grants = [t for t in self._grants.get(actor, []) if now - t < 86400]
        cross = [t for t in self._cross_sbu.get(actor, []) if now - t < 86400]

        sens_list = list(self._sens_touched.get(actor, []))
        sens_norm = (sum(sens_list) / len(sens_list)) if sens_list else 1.0
        sens_delta = max(0.0, float(current_sensitivity) - sens_norm)

        return BehaviorFeatures(
            hour_z=hour_z,
            device_novelty=device_novelty,
            failed_auth_24h=float(len(failed)),
            transfers_24h=float(len(transfers)),
            grants_24h=float(len(grants)),
            cross_sbu_flag=1.0 if cross else 0.0,
            sens_delta=sens_delta,
            first_time_asset=1.0 if not sens_list else 0.0,
        )


class NetraRiskAdapter:
    """RiskEngine implementation backed by NETRA + the feature extractor."""

    def __init__(self, netra: NetraEngine, extractor: AuditFeatureExtractor):
        self.netra = netra
        self.extractor = extractor

    def score(self, identity: Identity, action: str, resource: Resource | None,
              context: Context) -> RiskResult:
        sens = resource.sensitivity if resource else 0
        f = self.extractor.features(identity.did, current_sensitivity=sens)
        out = self.netra.score(f, identity=identity.did)
        return RiskResult(score=out.score, top_features=out.top_features,
                          model_version=out.model_version)


def kap_with_netra(netra: NetraEngine, extractor: AuditFeatureExtractor) -> KAPEngine:
    return KAPEngine(risk_engine=NetraRiskAdapter(netra, extractor))
