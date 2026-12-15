"""Unit tests for QIL ladder + KAP engine. Run: pytest backend/tests -q"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.qil.ladder import (
    audit_event_hash, build_manifest, h1_of, h3_of, merkle_proof, merkle_root, verify_ladder,
)
from app.policy.kap import (
    Band, Decision, Identity, KAPEngine, OpClass, Resource, Context, band_of,
)


# ── QIL ────────────────────────────────────────────────────────────

def test_qil_roundtrip():
    ct = b"x" * (5 * 1024 * 1024)  # 5 MiB → 2 blocks
    h1 = h1_of(ct)
    manifest, h2 = build_manifest("A1", "V1", ct, "application/pdf", "2026-08-28T00:00:00Z")
    meta = {"assetId": "A1", "type": 0, "sensitivity": 4, "owner": "0xabc"}
    h3 = h3_of(h1, h2, meta)
    verdict = verify_ladder(ct, manifest, h2, h3, meta)
    assert verdict.integrity_ok, verdict.detail


def test_qil_tamper_detection():
    ct = b"hello world"
    h1 = h1_of(ct)
    manifest, h2 = build_manifest("A1", "V1", ct, "text/plain", "t")
    meta = {"assetId": "A1"}
    h3 = h3_of(h1, h2, meta)

    # attacker flips one byte in stored ciphertext
    tampered = bytearray(ct); tampered[0] ^= 0xFF
    verdict = verify_ladder(bytes(tampered), manifest, h2, h3, meta)
    assert not verdict.h2_pass, "manifest recompute must fail on tampered content"
    assert not verdict.h3_pass

    # attacker swaps metadata (asset B's meta with A's content)
    verdict2 = verify_ladder(ct, manifest, h2, h3, {"assetId": "B2"})
    assert not verdict2.h3_pass, "H3 must bind content to metadata"


def test_audit_chain_and_merkle():
    events = [{"seq": 1, "action": "authn"}, {"seq": 2, "action": "read"}, {"seq": 3, "action": "transfer"}]
    prev = None
    hashes = []
    for e in events:
        h = audit_event_hash(e, prev)
        hashes.append(h)
        prev = h
    # tamper event 1 → event 2's hash changes
    tampered = audit_event_hash({"seq": 1, "action": "authn-EVIL"}, None)
    assert tampered != hashes[0]

    root = merkle_root(hashes)
    proof = merkle_proof(hashes, 1)
    assert len(proof) >= 1


# ── KAP ────────────────────────────────────────────────────────────

def _identity(**kw):
    base = dict(did="did:kavach:0x1", status="ACTIVE", roles=[{"role": "engineer", "sbu": 1, "project": 10}], clearance=4)
    base.update(kw)
    return Identity(**base)


def _resource(**kw):
    base = dict(resource_id="R1", sbu=1, project=10, sensitivity=2, required_roles=["engineer"])
    base.update(kw)
    return Resource(**base)


def test_kap_happy_path():
    kap = KAPEngine()
    d = kap.decide(_identity(), "read_doc", OpClass.READ, _resource(), Context(now=1000))
    assert d.decision in (Decision.ALLOW, Decision.STEP_UP)


def test_kap_inv2_ai_cannot_override_policy_deny():
    class MaxRisk:
        def score(self, *a, **k):
            from app.policy.kap import RiskResult
            return RiskResult(score=0)  # even zero risk
    kap = KAPEngine(risk_engine=MaxRisk())
    d = kap.decide(_identity(status="SUSPENDED"), "read", OpClass.READ, _resource(), Context(now=1000))
    assert d.decision == Decision.BLOCK and "identity_suspended" in d.reason_codes


def test_kap_canary_always_critical():
    kap = KAPEngine()
    d = kap.decide(_identity(is_canary=True), "read", OpClass.READ, _resource(), Context(now=1000))
    assert d.decision == Decision.BLOCK and "canary_touch_critical" in d.reason_codes


def test_kap_high_risk_read_step_up():
    class HighRisk:
        def score(self, *a, **k):
            from app.policy.kap import RiskResult
            return RiskResult(score=78, top_features=[{"feature": "off_hours", "contribution": 40}])
    kap = KAPEngine(risk_engine=HighRisk())
    d = kap.decide(_identity(), "read_doc", OpClass.READ, _resource(), Context(now=1000))
    assert d.decision == Decision.STEP_UP and d.requires_mfa


def test_kap_critical_risk_blocks():
    class CritRisk:
        def score(self, *a, **k):
            from app.policy.kap import RiskResult
            return RiskResult(score=95)
    kap = KAPEngine(risk_engine=CritRisk())
    d = kap.decide(_identity(), "read_doc", OpClass.READ, _resource(), Context(now=1000))
    assert d.decision == Decision.BLOCK


def test_kap_contractor_expiry_denies():
    kap = KAPEngine()
    d = kap.decide(
        _identity(contractor_expiry=500), "read", OpClass.READ, _resource(), Context(now=1000)
    )
    assert d.decision == Decision.BLOCK and "contractor_expired" in d.reason_codes


def test_kap_critical_state_dual_control_flag():
    kap = KAPEngine()
    d = kap.decide(_identity(), "transfer_s3", OpClass.CRITICAL_STATE, _resource(sensitivity=3), Context(now=1000))
    assert d.requires_dual_control and d.requires_mfa


def test_kap_band_thresholds():
    assert band_of(0) == Band.LOW
    assert band_of(34) == Band.LOW
    assert band_of(35) == Band.MEDIUM
    assert band_of(64) == Band.MEDIUM
    assert band_of(65) == Band.HIGH
    assert band_of(85) == Band.CRITICAL
    assert band_of(100) == Band.CRITICAL


def test_kap_clearance_denies():
    kap = KAPEngine()
    d = kap.decide(_identity(clearance=2), "read", OpClass.READ, _resource(sensitivity=4), Context(now=1000))
    assert d.decision == Decision.BLOCK and "clearance_insufficient" in d.reason_codes


# ── asset versions (append-only H3 chain) ───────────────────────────
def _versioned_container():
    from eth_account import Account
    from app.assets.service import AssetMeta
    from app.runtime import Container

    c = Container()
    owner = Account.create().address
    c.chain.register_identity(owner, 1, [Account.create().address for _ in range(3)], "")
    c.chain.activate_identity(owner)
    meta = AssetMeta(asset_id=77, asset_type=0, sensitivity=2, sbu=1, project=1, owner=owner,
                     mime="text/plain", display_name="spec")
    v1 = c.assets.register_asset(meta, b"version one", actor=owner)
    return c, owner, v1


def test_add_version_moves_head_and_links_previous():
    c, owner, v1 = _versioned_container()
    v2 = c.assets.add_version(77, b"version two", actor=owner)
    assert v2["h3"] != v1["h3"]
    assert c.chain.asset_head(77) == v2["h3"]
    assert c.chain.asset_info(77).h3 == v1["h3"]          # first anchor is immutable
    assert c.assets.verify(77)["integrity_ok"]
    assert c.assets.read(77, actor=owner)[1] == b"version two"
    assert c.assets._assets[77]["prev_version_h3"] == v1["h3"]
    assert [h["h3"] for h in c.assets._assets[77]["history"]] == [v1["h3"]]


def test_rollback_to_older_version_is_detected_at_l3():
    c, owner, v1 = _versioned_container()
    old = dict(c.assets._assets[77])
    c.assets.add_version(77, b"version two", actor=owner)
    # attacker with full off-chain control restores the complete, self-consistent old record
    c.assets._assets[77] = old
    res = c.assets.verify(77)
    assert res["layers"]["L1_content"] and res["layers"]["L2_storage"]
    assert not res["layers"]["L3_chain_anchor"] and not res["integrity_ok"]


def test_version_refused_on_locked_asset():
    import pytest
    from app.chain.backend import ChainError

    c, owner, _ = _versioned_container()
    c.chain.lock_asset(77)
    with pytest.raises(ChainError) as e:
        c.assets.add_version(77, b"version two", actor=owner)
    assert e.value.reason == "asset_locked"


def test_anchored_metadata_hash_is_the_real_m():
    from app.assets.service import _meta_dict
    from app.qil.ladder import meta_hash_of

    c, owner, _ = _versioned_container()
    meta = c.assets.meta_of(77)
    assert c.chain.asset_info(77).meta_hash == "0x" + meta_hash_of(_meta_dict(meta), None).hex()


def test_rotation_requires_recovery_and_seal_is_anchored():
    import pytest
    from app.chain.backend import ChainError

    c, owner, _ = _versioned_container()
    with pytest.raises(ChainError) as e:
        c.chain.rotate_operational_key(owner, owner)
    assert e.value.reason == "rotation_requires_recovery"

    rec = c.seal_audit()
    proof = c.audit.membership_proof(1)
    assert c.chain.verify_membership(rec.index, proof["event_hash"], proof["proof"])
    assert not c.chain.verify_membership(rec.index, "0x" + "ab" * 32, proof["proof"])
    with pytest.raises(ChainError):                      # same root cannot be anchored twice
        c.chain.anchor_seal(rec.merkle_root, rec.event_count)


def test_failed_anchor_leaves_batch_unsealed():
    import pytest

    c, owner, _ = _versioned_container()
    n = len(c.audit.unsealed_events())

    def down(root, count):
        raise ConnectionError("chain unreachable")

    with pytest.raises(ConnectionError):
        c.audit.seal(down)
    assert len(c.audit.unsealed_events()) == n and c.audit.seals() == []
    assert c.seal_audit().event_count == n


def test_retry_after_failed_anchor_seals_the_same_batch():
    """A seal whose anchoring timed out is retried with the same boundary, and a root the
    chain confirmed in the meantime is adopted instead of being anchored again."""
    import pytest

    c, owner, _ = _versioned_container()
    n = len(c.audit.unsealed_events())
    landed = {}

    def times_out_but_lands(root, count):
        landed["idx"] = c.chain.anchor_seal(root, count)     # the transaction is mined later ...
        raise TimeoutError("no receipt")                      # ... after the caller gave up

    with pytest.raises(TimeoutError):
        c.audit.seal(times_out_but_lands)
    c.audit.append(actor_did=owner, action="asset_read", decision="ALLOW", resource="77")
    rec = c.seal_audit()
    assert rec.event_count == n                               # same batch, not n + 1
    assert c.chain.seal_root(landed["idx"]) == (rec.merkle_root, n)
    assert c.audit.verify_seals(c.chain.seal_root) == (True, 0)
    assert c.seal_audit().event_count == 1                    # the later event goes in the next seal
    assert c.audit.verify_seals(c.chain.seal_root) == (True, 0)
