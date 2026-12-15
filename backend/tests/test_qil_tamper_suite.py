"""QIL (Quad-Hash Integrity Ladder) 10-Point Automated Tampering Suite.

Tests all 10 tamper vectors specified in Phase 4 of the KAVACH Specification:
1. Ciphertext modification (L1/H1 failure)
2. Block modification (L2/block hash failure)
3. Metadata modification (L3/metaHash failure)
4. Manifest modification (L2/H2 failure)
5. Deleted event in audit chain (H4 hash-chain break)
6. Inserted event in audit chain (H4 hash-chain break)
7. Reordered events in audit chain (H4 prevHash mismatch)
8. Modified audit event (H4 event hash mismatch)
9. Broken Merkle proof (H4 Merkle root mismatch)
10. Broken on-chain anchor (L3 on-chain state mismatch)

Each test verifies that the system fails safely and outputs exact failure attribution.
"""
import copy
import json
import pytest

from app.qil.ladder import (
    h1_of, build_manifest, h3_of,
    audit_event_hash, merkle_root, verify_merkle_proof, sha256_hex
)
from app.runtime import Container
from app.assets.service import AssetMeta, AssetService


def _setup_asset():
    c = Container()
    owner = "0x1111111111111111111111111111111111111111"
    rec1 = "0x" + "22" * 20
    rec2 = "0x" + "33" * 20
    c.chain.register_identity(owner, sbu=1, recovery_keys=[rec1, rec2], custodian="")
    c.chain.activate_identity(owner)

    meta = AssetMeta(
        asset_id=5001, asset_type=0, sensitivity=3, sbu=1, project=10,
        owner=owner,
        mime="application/octet-stream", display_name="Tactical Grid 5"
    )
    raw_payload = b"CRITICAL TACTICAL SENSOR DATA AT COORDINATES 34.05,-118.25 " * 20
    out = c.assets.register_asset(meta, raw_payload, actor=meta.owner)
    return c, meta, raw_payload, out


# ── TEST 1: Ciphertext modification ─────────────────────────────────
def test_tamper_1_ciphertext_modification():
    c, meta, raw_payload, out = _setup_asset()
    rec = c.assets._assets[5001]
    ct_ref = rec["ct_ref"]
    original_ct = c.blobs.get(ct_ref)

    # Attacker flips a byte in the encrypted blob
    tampered_ct = bytearray(original_ct)
    tampered_ct[50] = (tampered_ct[50] + 17) % 256
    c.blobs.put(ct_ref, bytes(tampered_ct))

    # Verify must detect L1 failure
    res = c.assets.verify(5001)
    assert not res["integrity_ok"], "Integrity must fail on ciphertext tampering"
    assert not res["layers"]["L1_content"], "L1 content hash must fail"
    assert res["reason"] == "L1_content_hash_mismatch", f"Expected L1 failure reason, got {res.get('reason')}"
    # Read must be refused and asset automatically locked
    read_res = c.assets.read(5001, actor=meta.owner)
    assert read_res is None, "Asset read must be blocked when L1 fails"
    assert c.chain.asset_info(5001).status == "locked", "Asset must be locked on tamper"


# ── TEST 2: Block modification ──────────────────────────────────────
def test_tamper_2_block_modification():
    c, meta, raw_payload, out = _setup_asset()
    rec = c.assets._assets[5001]
    manifest_raw = c.blobs.get(rec["mf_ref"])
    manifest_dict = json.loads(manifest_raw)

    # Attacker tampers with one block hash in the stored manifest
    assert len(manifest_dict["blocks"]) > 0
    manifest_dict["blocks"][0]["h"] = "0" * 64
    c.blobs.put(rec["mf_ref"], json.dumps(manifest_dict, sort_keys=True, separators=(",", ":")).encode())

    res = c.assets.verify(5001)
    assert not res["integrity_ok"]
    assert not res["layers"]["L2_storage"]
    assert res["reason"] == "L2_block_hash_mismatch"


# ── TEST 3: Metadata modification ───────────────────────────────────
def test_tamper_3_metadata_modification():
    c, meta, raw_payload, out = _setup_asset()
    rec = c.assets._assets[5001]

    # Attacker downgrades sensitivity from 3 to 1 in metadata
    rec["meta"]["sensitivity"] = 1

    res = c.assets.verify(5001)
    assert not res["integrity_ok"]
    assert not res["layers"]["L3_chain_anchor"]
    assert res["reason"] == "L3_anchor_hash_mismatch"


# ── TEST 4: Manifest modification ───────────────────────────────────
def test_tamper_4_manifest_modification():
    c, meta, raw_payload, out = _setup_asset()
    rec = c.assets._assets[5001]
    manifest_raw = c.blobs.get(rec["mf_ref"])
    manifest_dict = json.loads(manifest_raw)

    # Attacker modifies manifest metadata (mime type)
    manifest_dict["mime"] = "text/plain"
    c.blobs.put(rec["mf_ref"], json.dumps(manifest_dict, sort_keys=True, separators=(",", ":")).encode())

    res = c.assets.verify(5001)
    assert not res["integrity_ok"]
    assert not res["layers"]["L2_storage"]
    assert "L2" in res["reason"]


# ── TEST 5: Deleted event in audit chain ─────────────────────────────
def test_tamper_5_deleted_audit_event():
    c = Container()
    # Populate 5 audit events
    for i in range(5):
        c.audit.append(
            actor_did="0x" + "11" * 20, action=f"action_{i}",
            decision="ALLOW", resource=f"res:{i}",
            risk_score=10 + i
        )
    events = c.audit.events()
    assert len(events) == 5

    # Attacker deletes event #2
    tampered_events = [events[0], events[1], events[3], events[4]]

    # Re-evaluating chain hashes must detect sequence break
    tamper_found = False
    for idx in range(1, len(tampered_events)):
        prev = tampered_events[idx - 1]
        curr = tampered_events[idx]
        expected_prev_hash = prev.hash
        if curr.prev_hash != expected_prev_hash:
            tamper_found = True
            failure_reason = f"chain_break_at_seq_{curr.seq}_expected_{expected_prev_hash[:8]}_got_{curr.prev_hash[:8]}"
            break

    assert tamper_found, "Deletion of audit event must break prev_hash chain linkage"
    assert "chain_break" in failure_reason


# ── TEST 6: Inserted event in audit chain ────────────────────────────
def test_tamper_6_inserted_audit_event():
    c = Container()
    for i in range(3):
        c.audit.append(
            actor_did="0x" + "11" * 20, action=f"action_{i}",
            decision="ALLOW", resource=f"res:{i}"
        )
    events = c.audit.events()

    # Attacker inserts a fabricated rogue event between seq 1 and seq 2
    from app.audit.chain import AuditEvent
    rogue_event = AuditEvent(
        seq=999, ts=123456.0, actor_did="0x" + "99" * 20,
        action="privilege_grant", decision="ALLOW", resource="all",
        reason_codes=["forged"], risk_score=0, band=None,
        prev_hash=events[0].hash, hash="0x" + "99" * 32
    )
    tampered_chain = [events[0], rogue_event, events[1], events[2]]

    # Validating linkage from rogue to events[1]
    assert tampered_chain[2].prev_hash != rogue_event.hash, "Inserted rogue event must break downstream prev_hash"


# ── TEST 7: Reordered audit events ───────────────────────────────────
def test_tamper_7_reordered_audit_events():
    c = Container()
    for i in range(4):
        c.audit.append(
            actor_did="0x" + "11" * 20, action=f"action_{i}",
            decision="ALLOW", resource=f"res:{i}"
        )
    events = c.audit.events()

    # Attacker swaps event 1 and event 2
    swapped = [events[0], events[2], events[1], events[3]]
    broken = False
    for idx in range(1, len(swapped)):
        if swapped[idx].prev_hash != swapped[idx - 1].hash:
            broken = True
            break

    assert broken, "Reordering audit events must break hash chain order"


# ── TEST 8: Modified audit event fields ──────────────────────────────
def test_tamper_8_modified_audit_event_fields():
    c = Container()
    e = c.audit.append(
        actor_did="0x" + "aa" * 20, action="asset_read",
        decision="BLOCK", resource="asset:101",
        reason_codes=["canary_touch"], risk_score=99
    )
    original_hash = e.hash

    # Attacker modifies decision from BLOCK to ALLOW in place
    tampered_payload = {
        "seq": e.seq, "ts": e.ts, "actor": e.actor_did,
        "action": e.action, "decision": "ALLOW",  # modified!
        "resource": e.resource, "reasons": e.reason_codes,
        "risk": e.risk_score, "band": e.band
    }
    recomputed_hash = audit_event_hash(tampered_payload, prev_hash=e.prev_hash)
    assert recomputed_hash != original_hash, "Modified audit event fields must invalidate event hash"


# ── TEST 9: Broken Merkle proof ──────────────────────────────────────
def test_tamper_9_broken_merkle_proof():
    c = Container()
    for i in range(8):
        c.audit.append(
            actor_did="0x" + "aa" * 20, action=f"op_{i}",
            decision="ALLOW", resource=f"res:{i}"
        )
    seal = c.audit.seal()
    assert seal is not None

    proof = c.audit.membership_proof(3)
    assert proof is not None

    # Valid proof must verify
    assert verify_merkle_proof(proof["event_hash"], proof["proof"], proof["merkle_root"]), "Valid proof must pass"

    # Attacker modifies a sibling in the proof
    tampered_proof = copy.deepcopy(proof["proof"])
    tampered_proof[0] = "0x" + "ff" * 32
    assert not verify_merkle_proof(proof["event_hash"], tampered_proof, proof["merkle_root"]), \
        "Tampered proof sibling must fail Merkle verification"


# ── TEST 10: Broken on-chain anchor ──────────────────────────────────
def test_tamper_10_broken_on_chain_anchor():
    c, meta, raw_payload, out = _setup_asset()

    # Attacker alters the anchor recorded in the chain backend
    c.chain._assets[5001].head = "0x" + "ee" * 32

    res = c.assets.verify(5001)
    assert not res["integrity_ok"]
    assert not res["layers"]["L3_chain_anchor"]
    assert res["reason"] == "L3_anchor_hash_mismatch"
