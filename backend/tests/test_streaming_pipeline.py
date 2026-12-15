"""Test suite for NETRA Live Telemetry Streaming, Drift Detection, and Dynamic Retraining."""
import numpy as np
import pytest
from app.risk.netra import BehaviorFeatures, NetraEngine
from app.risk.pipeline import ProductionModelTrainingPipeline, compute_ks_statistic
from app.risk.streaming import StreamingTelemetryBus, TelemetryEvent


def test_ks_statistic_identical_vs_drifted():
    # Identical distributions should have small KS statistic
    np.random.seed(42)
    sample1 = np.random.normal(0, 1, 500)
    sample2 = np.random.normal(0, 1, 500)
    ks_same = compute_ks_statistic(sample1, sample2)
    assert ks_same < 0.10

    # Drifted distribution (mean shifted from 0 to 2.5)
    sample_drift = np.random.normal(2.5, 1, 500)
    ks_drift = compute_ks_statistic(sample1, sample_drift)
    assert ks_drift > 0.60


def test_streaming_ingestion_and_poisoning_guard():
    bus = StreamingTelemetryBus()
    engine = NetraEngine()
    pipeline = ProductionModelTrainingPipeline(
        netra_engine=engine,
        bus=bus,
        window_size=100,
        min_samples_to_retrain=10,
    )

    # Ingest 20 benign events
    for i in range(20):
        ev = TelemetryEvent(
            actor_did=f"did:kavach:user_{i}",
            action="asset.read",
            features=[0.1] * 18,
            flagged_as_anomaly=False,
        )
        res = pipeline.ingest_telemetry_event(ev)
        assert res["accepted_for_training"] is True
        assert res["corpus_size"] == i + 1

    # Ingest an anomaly/attack event (data-poisoning attempt)
    poison_ev = TelemetryEvent(
        actor_did="did:kavach:attacker",
        action="asset.exfiltrate",
        features=[9.9] * 18,
        flagged_as_anomaly=True,  # POISON!
    )
    poison_res = pipeline.ingest_telemetry_event(poison_ev)
    assert poison_res["accepted_for_training"] is False
    assert "POISONING_GUARD" in poison_res["reason"]

    # Corpus size must NOT increase
    status = pipeline.get_status()
    assert status["corpus_size"] == 20
    assert status["poisoning_rejections"] == 1


def test_drift_detection_and_dynamic_hotswap():
    np.random.seed(42)
    bus = StreamingTelemetryBus()
    engine = NetraEngine()
    pipeline = ProductionModelTrainingPipeline(
        netra_engine=engine,
        bus=bus,
        window_size=500,
        drift_threshold=0.35,
        min_samples_to_retrain=30,
    )

    # Initial baseline
    baseline = np.random.normal(loc=0.0, scale=1.0, size=(100, 18))
    pipeline.set_baseline(baseline)

    # Ingest 30 normal events
    for i in range(30):
        vec = list(np.random.normal(loc=0.0, scale=1.0, size=18))
        pipeline.ingest_telemetry_event(TelemetryEvent(
            actor_did=f"did:kavach:user_{i}",
            features=vec,
            flagged_as_anomaly=False
        ))

    drift_detected, drift_score = pipeline.detect_feature_drift()
    assert drift_detected is False

    # Ingest 50 shifted/drifted events (off-hours pattern shift: mean = 3.0)
    for i in range(50):
        vec = list(np.random.normal(loc=3.0, scale=1.0, size=18))
        pipeline.ingest_telemetry_event(TelemetryEvent(
            actor_did=f"did:kavach:user_{i}",
            features=vec,
            flagged_as_anomaly=False
        ))

    drift_detected, drift_score = pipeline.detect_feature_drift()
    assert drift_detected is True
    assert drift_score >= 0.35

    # Retrain and hot-swap model
    initial_version = engine.model_version
    meta = pipeline.retrain_and_hotswap(reason="drift_exceeded_threshold")
    assert meta is not None
    assert meta.sample_count == 80
    assert meta.version != initial_version
    assert "stream" in meta.version

    # Verify model is active in engine and scoring immediately
    assert engine.model_version == meta.version
    f = BehaviorFeatures(hour_z=0.2, device_novelty=0.0)
    score_res = engine.score(f)
    assert score_res.model_version == meta.version
    assert 0 <= score_res.score <= 100
