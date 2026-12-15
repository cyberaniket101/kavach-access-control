"""NETRA v0.2: per-identity baselines, train-fitted scales, layout compatibility."""
import numpy as np
import pytest

from app.risk.netra import (
    FEATURE_ORDER, MODEL_FEATURES, N_FEATURES, N_MODEL_FEATURES, POPULATION, RULE_CAP,
    BehaviorFeatures, IdentityBaselines, NetraEngine, RuleEngine, TrainFittedScale,
    rule_points_batch, to_model_matrix,
)

H = MODEL_FEATURES.index("hour_z")


def _two_identity_data(n=300, seed=0):
    """alice works around z=0 on hour_z; bob around z=+3. Everything else is noise."""
    rng = np.random.default_rng(seed)
    X = rng.normal(0, 0.3, size=(2 * n, N_MODEL_FEATURES))
    X[:n, H] += 0.0
    X[n:, H] += 3.0
    ids = ["alice"] * n + ["bob"] * n
    return X, ids


def test_risk_ewma_is_not_a_model_input():
    assert "risk_ewma" in FEATURE_ORDER and "risk_ewma" not in MODEL_FEATURES
    assert N_MODEL_FEATURES == N_FEATURES - 1


def test_layout_conversion_accepts_both_widths_and_rejects_others():
    X18 = np.arange(2 * N_FEATURES, dtype=float).reshape(2, N_FEATURES)
    X17 = to_model_matrix(X18)
    assert X17.shape == (2, N_MODEL_FEATURES)
    assert np.array_equal(to_model_matrix(X17), X17)
    with pytest.raises(ValueError):
        to_model_matrix(np.zeros((2, 5)))


def test_train_fitted_scale_maps_median_to_zero_and_saturates():
    s = np.linspace(0, 1, 1001)
    sc = TrainFittedScale().fit(s)
    assert sc(sc.med) == pytest.approx(0.0)
    assert sc(sc.med - 1.0) == 0.0
    assert sc(sc.med + 3 * (sc.q99 - sc.med)) == pytest.approx(100.0)
    assert sc(10.0) == 100.0


def test_rule_points_are_rescaled_to_0_100():
    f = BehaviorFeatures(device_novelty=1.0, hour_z=3.0, failed_auth_24h=5, cross_sbu_flag=1,
                         sens_delta=3, transfers_24h=9)
    raw, _ = RuleEngine().points(f)
    assert raw == RULE_CAP
    assert RuleEngine().scaled(f) == pytest.approx(100.0)
    assert rule_points_batch(f.model_vector())[0] == pytest.approx(100.0)


def test_identity_baseline_is_relative_to_own_history():
    X, ids = _two_identity_data()
    b = IdentityBaselines().fit(X, ids)
    x = np.zeros((1, N_MODEL_FEATURES)); x[0, H] = 3.0
    # z = +3 on hour_z is normal for bob and unusual for alice
    assert b.deviation(x, ["bob"])[0] < b.deviation(x, ["alice"])[0]


def test_unseen_identity_falls_back_to_population():
    X, ids = _two_identity_data()
    b = IdentityBaselines().fit(X, ids)
    x = np.zeros((1, N_MODEL_FEATURES))
    pop = b.mu[-1], b.sd[-1]
    assert np.allclose(pop[0], X.mean(0))
    z = np.clip((x - pop[0]) / pop[1], -6, 6)
    assert b.deviation(x, ["carol"])[0] == pytest.approx(np.sqrt((z * z).mean()))


def test_shrinkage_pulls_sparse_identities_toward_population():
    X, ids = _two_identity_data()
    X = np.vstack([X, np.full((2, N_MODEL_FEATURES), 5.0)])
    ids = ids + ["dave", "dave"]
    b = IdentityBaselines(shrink_k=10).fit(X, ids)
    dave = b.mu[b.index["dave"]]
    # two windows at 5.0 move dave's mean only 2/12 of the way from the population mean
    pop = X.mean(0)
    assert np.allclose(dave, (2 * 5.0 + 10 * pop) / 12)


def test_engine_scores_identity_relative_and_bounded():
    X, ids = _two_identity_data()
    eng = NetraEngine(random_state=0).fit(X, ids)
    assert eng.trained and eng.g_scale is not None and eng.p_scale is not None
    f = BehaviorFeatures.from_model_vector(np.where(np.arange(N_MODEL_FEATURES) == H, 3.0, 0.0))
    alice, bob = eng.score(f, identity="alice"), eng.score(f, identity="bob")
    assert bob.components["baseline"] < alice.components["baseline"]
    for r in (alice, bob, eng.score(f)):
        assert 0 <= r.score <= 100 and len(r.top_features) == 3
        assert r.model_version == "netra-v0.2"


def test_scalar_and_batch_paths_agree():
    X, ids = _two_identity_data(n=100, seed=3)
    eng = NetraEngine(random_state=1).fit(X, ids)
    a_g, a_p, p_r = eng.components_batch(X[:20], ids[:20])
    hyb = NetraEngine.hybrid(a_g, a_p, p_r)
    for i in range(20):
        r = eng.score(BehaviorFeatures.from_model_vector(X[i]), identity=ids[i])
        assert r.score == int(round(float(hyb[i])))


def test_fit_without_identities_uses_population_baseline():
    X, _ = _two_identity_data(n=50)
    eng = NetraEngine().fit(X)
    assert list(eng.baselines.index) == [POPULATION]
    assert 0 <= eng.score(BehaviorFeatures()).score <= 100


def test_too_little_training_data_keeps_cold_start():
    eng = NetraEngine().fit(np.zeros((10, N_FEATURES)))
    assert not eng.trained
    r = eng.score(BehaviorFeatures(hour_z=1.0, device_novelty=1.0))
    assert r.components["baseline"] == pytest.approx(60.0)


def test_hot_swap_with_training_matrix_refits_scale():
    from sklearn.ensemble import IsolationForest
    rng = np.random.default_rng(0)
    M = rng.normal(size=(200, N_FEATURES))
    new = IsolationForest(n_estimators=50, random_state=0).fit(M)
    eng = NetraEngine()
    eng.update_model(new, "swap-1", training_matrix=M)
    assert eng.g_scale is not None and eng.model_version == "swap-1"
    assert 0 <= eng.score(BehaviorFeatures()).score <= 100
    eng.update_model(new, "swap-2")
    assert eng.g_scale is None  # legacy calibration until refitted


def test_adapter_passes_identity_to_scorer():
    from app.policy.kap import Context, Identity
    from app.risk.adapter import AuditFeatureExtractor, NetraRiskAdapter

    seen = {}

    class Spy(NetraEngine):
        def score(self, f, identity=None):
            seen["identity"] = identity
            return super().score(f, identity)

    adapter = NetraRiskAdapter(Spy(), AuditFeatureExtractor())
    ident = Identity.__new__(Identity)
    object.__setattr__(ident, "did", "did:kavach:alice")
    adapter.score(ident, "asset.read", None, Context.__new__(Context))
    assert seen["identity"] == "did:kavach:alice"
