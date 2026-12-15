"""Production Continuous Training Pipeline for NETRA Behavioral AI.

Features:
1. Live streaming ingestion from Redis Streams / telemetry bus.
2. Data-Poisoning Protection: Rejects anomalous / flagged events from corrupting baselines.
3. Distributional Drift Detection: Two-sample Kolmogorov-Smirnov test over sliding windows.
4. Dynamic Retraining: Asynchronously trains updated Isolation Forest models.
5. Zero-Downtime Hot-Swapping: Atomically swaps model references in NetraEngine.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    SKLEARN = True
except ImportError:
    SKLEARN = False

from app.risk.netra import NetraEngine
from app.risk.streaming import StreamingTelemetryBus, TelemetryEvent, telemetry_bus


def compute_ks_statistic(sample1: np.ndarray, sample2: np.ndarray) -> float:
    """Computes two-sample Kolmogorov-Smirnov statistic D = max |F1(x) - F2(x)|."""
    if len(sample1) == 0 or len(sample2) == 0:
        return 0.0
    s1 = np.sort(sample1)
    s2 = np.sort(sample2)
    combined = np.concatenate([s1, s2])
    cdf1 = np.searchsorted(s1, combined, side="right") / len(s1)
    cdf2 = np.searchsorted(s2, combined, side="right") / len(s2)
    return float(np.max(np.abs(cdf1 - cdf2)))


@dataclass
class TrainingRunMetadata:
    version: str
    timestamp: float
    sample_count: int
    drift_score: float
    retrain_reason: str
    contamination: float = 0.02


class ProductionModelTrainingPipeline:
    """Orchestrates streaming ingestion, drift monitoring, and dynamic model retraining."""

    def __init__(
        self,
        netra_engine: NetraEngine,
        bus: StreamingTelemetryBus = telemetry_bus,
        window_size: int = 1000,
        drift_threshold: float = 0.15,
        min_samples_to_retrain: int = 50,
    ):
        self.netra = netra_engine
        self.bus = bus
        self.window_size = window_size
        self.drift_threshold = drift_threshold
        self.min_samples_to_retrain = min_samples_to_retrain

        self._lock = threading.RLock()
        self._verified_training_corpus: List[np.ndarray] = []
        self._baseline_distribution: Optional[np.ndarray] = None
        self._training_history: List[TrainingRunMetadata] = []
        self._poisoning_rejections = 0

    def ingest_telemetry_event(self, event: TelemetryEvent) -> Dict[str, Any]:
        """Ingests a telemetry event with strict data-poisoning validation."""
        # 1. Publish to live stream
        self.bus.publish(event)

        # 2. Data Poisoning Protection:
        # Refuse to train on anomalous or high-risk events (hygiene invariant)
        if event.flagged_as_anomaly:
            with self._lock:
                self._poisoning_rejections += 1
            return {
                "accepted_for_training": False,
                "reason": "POISONING_GUARD: Anomaly-flagged telemetry excluded from training corpus",
                "event_id": event.event_id,
            }

        vec = np.array(event.features, dtype=np.float64)
        with self._lock:
            self._verified_training_corpus.append(vec)
            if len(self._verified_training_corpus) > self.window_size:
                self._verified_training_corpus.pop(0)

        # 3. Check for statistical drift
        drift_detected, drift_score = self.detect_feature_drift()

        return {
            "accepted_for_training": True,
            "corpus_size": len(self._verified_training_corpus),
            "drift_detected": drift_detected,
            "drift_score": round(drift_score, 4),
            "event_id": event.event_id,
        }

    def detect_feature_drift(self) -> Tuple[bool, float]:
        """Evaluates Kolmogorov-Smirnov drift against baseline distribution."""
        with self._lock:
            if self._baseline_distribution is None or len(self._verified_training_corpus) < 30:
                return False, 0.0

            current_window = np.array(self._verified_training_corpus)
            # Evaluate drift on first 3 primary features (e.g. hour_z, device_novelty, resources_1h)
            max_drift = 0.0
            for col in range(min(3, current_window.shape[1])):
                d = compute_ks_statistic(self._baseline_distribution[:, col], current_window[:, col])
                if d > max_drift:
                    max_drift = d

            drift_detected = max_drift >= self.drift_threshold
            return drift_detected, max_drift

    def set_baseline(self, baseline_matrix: np.ndarray):
        """Sets the reference baseline distribution for drift comparison."""
        with self._lock:
            self._baseline_distribution = np.copy(baseline_matrix)

    def retrain_and_hotswap(self, reason: str = "scheduled") -> Optional[TrainingRunMetadata]:
        """Asynchronously retrains Isolation Forest on sliding window and hot-swaps model."""
        if not SKLEARN:
            return None

        with self._lock:
            if len(self._verified_training_corpus) < self.min_samples_to_retrain:
                return None
            training_data = np.array(self._verified_training_corpus)

        _, drift_score = self.detect_feature_drift()

        # Train updated model
        new_model = IsolationForest(
            n_estimators=200,
            contamination=0.02,
            random_state=int(time.time()) % 10000,
        )
        new_model.fit(training_data)

        # Generate new model version tag
        new_version = f"netra-v0.2.1-stream-{int(time.time())}"

        # Zero-downtime atomic hot-swap
        self.netra.update_model(new_model, version=new_version, training_matrix=training_data)

        # Update baseline distribution
        self.set_baseline(training_data)

        meta = TrainingRunMetadata(
            version=new_version,
            timestamp=time.time(),
            sample_count=len(training_data),
            drift_score=drift_score,
            retrain_reason=reason,
        )

        with self._lock:
            self._training_history.append(meta)

        return meta

    def get_status(self) -> Dict[str, Any]:
        """Returns pipeline diagnostics, drift scores, and training history."""
        with self._lock:
            drift_detected, drift_score = self.detect_feature_drift()
            return {
                "active_model_version": self.netra.model_version,
                "is_model_trained": self.netra.trained,
                "corpus_size": len(self._verified_training_corpus),
                "window_capacity": self.window_size,
                "poisoning_rejections": self._poisoning_rejections,
                "drift_detected": drift_detected,
                "drift_score": round(drift_score, 4),
                "drift_threshold": self.drift_threshold,
                "total_retrain_runs": len(self._training_history),
                "last_run": self._training_history[-1].__dict__ if self._training_history else None,
            }
