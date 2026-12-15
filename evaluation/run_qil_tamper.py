"""QIL tamper replay with ablations (uses the deployed ladder and audit-chain code).

Asset side: random multi-block ciphertexts; each tamper class is applied by an
adversary who controls object storage and the application database (so stored
H1/H2 copies can be rewritten) but not the on-chain anchor of the requested version.
Configurations compared:
  single  : one anchored content hash, anchor = H1                       (baseline B2)
  no_meta : anchor = keccak(H1 || H2), metadata not bound
  no_mf   : anchor = keccak(H1 || m),  manifest not bound
  full    : QIL L1-L3 as deployed (verify_ladder)
Audit side: hash chain only vs hash chain + anchored batch seals.
"""
from __future__ import annotations

import copy
import json
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path

import numpy as np

import _paths  # noqa: F401,E402  (adds backend/ to sys.path)
from app.audit.chain import AuditChain  # noqa: E402
from app.qil.ladder import (BLOCK_SIZE, StorageManifest, build_manifest, canonical_meta, h1_of,  # noqa: E402
                            h3_of, keccak256, merkle_proof, merkle_root, sha256_hex,
                            verify_ladder, verify_merkle_proof)

TRIALS = 100
MiB = 1024 * 1024


def anchors(ct, manifest_h2, meta, prev):
    h1 = h1_of(ct)
    m = keccak256(canonical_meta({**meta, "prevVersionH3": prev}).encode())
    return {"single": "0x" + h1,
            "no_meta": "0x" + keccak256(bytes.fromhex(h1) + bytes.fromhex(manifest_h2)).hex(),
            "no_mf": "0x" + keccak256(bytes.fromhex(h1) + m).hex(),
            "full": h3_of(h1, manifest_h2, meta, prev)}


def make_asset(rng, asset_id, prev=None):
    n = int(rng.integers(2 * BLOCK_SIZE + 1, 4 * BLOCK_SIZE))       # 3-4 blocks of 4 MiB
    ct = rng.bytes(n)
    manifest, h2 = build_manifest(str(asset_id), "v%d" % rng.integers(1, 10**6), ct,
                                  "application/octet-stream", "2026-12-01T00:00:00Z")
    meta = {"asset_id": asset_id, "type": 0, "sensitivity": int(rng.integers(2, 5)),
            "sbu": int(rng.integers(1, 4)), "project": 10, "owner": "0x" + "ab" * 20}
    return {"ct": ct, "manifest": manifest, "h2": h2, "h1": h1_of(ct), "meta": meta, "prev": prev,
            "anchor": anchors(ct, h2, meta, prev)}


def rebuild(a, ct):
    """Adversary rewrites manifest and the off-chain H1/H2 copies to match new bytes."""
    m, h2 = build_manifest(a["manifest"].asset_id, a["manifest"].version_id, ct,
                           a["manifest"].mime, a["manifest"].created_at)
    return {**a, "ct": ct, "manifest": m, "h2": h2, "h1": h1_of(ct)}


def tamper(kind, a, rng, older=None):
    ct = a["ct"]
    if kind == "T1_ciphertext_flip":
        b = bytearray(ct); i = int(rng.integers(len(b))); b[i] ^= 1 << int(rng.integers(8))
        return {**a, "ct": bytes(b)}
    if kind == "T2_ciphertext_and_manifest_rewritten":
        b = bytearray(ct); i = int(rng.integers(len(b))); b[i] ^= 0xFF
        return rebuild(a, bytes(b))
    if kind == "T3_metadata_changed":
        return {**a, "meta": {**a["meta"], "sensitivity": 1}}
    if kind == "T4_blocks_reordered_consistently":
        blocks = [ct[i:i + BLOCK_SIZE] for i in range(0, len(ct), BLOCK_SIZE)]
        blocks[0], blocks[1] = blocks[1], blocks[0]
        return rebuild(a, b"".join(blocks))
    if kind == "T5_truncated_consistently":
        return rebuild(a, ct[:BLOCK_SIZE * 2])
    if kind == "T6_manifest_only_edit":
        m = copy.deepcopy(a["manifest"]); m.mime = "text/plain"
        return {**a, "manifest": m, "h2": sha256_hex(m.canonical().encode())}
    if kind == "T7_older_version_substituted":
        return {**older, "anchor": a["anchor"], "prev": a["prev"]}   # verifier still asks for the requested version
    if kind == "N1_untouched":
        return a
    raise ValueError(kind)


def verify(cfg, t):
    """True = verification passes (tamper NOT detected)."""
    h1 = h1_of(t["ct"])
    if cfg == "single":
        return ("0x" + h1) == t["anchor"]["single"]
    if cfg == "no_meta":
        m, h2 = build_manifest(t["manifest"].asset_id, t["manifest"].version_id, t["ct"], t["manifest"].mime, t["manifest"].created_at)
        blocks_ok = [b["h"] for b in m.blocks] == [b["h"] for b in t["manifest"].blocks] and h2 == t["h2"]
        return blocks_ok and ("0x" + keccak256(bytes.fromhex(h1) + bytes.fromhex(t["h2"])).hex()) == t["anchor"]["no_meta"]
    if cfg == "no_mf":
        m = keccak256(canonical_meta({**t["meta"], "prevVersionH3": t["prev"]}).encode())
        return ("0x" + keccak256(bytes.fromhex(h1) + m).hex()) == t["anchor"]["no_mf"]
    v = verify_ladder(t["ct"], t["manifest"], t["h2"], t["anchor"]["full"], t["meta"], t["prev"], expected_h1_hex=t["h1"])
    return v.integrity_ok, v.detail["reason"]


ASSET_KINDS = ["T1_ciphertext_flip", "T2_ciphertext_and_manifest_rewritten", "T3_metadata_changed",
               "T4_blocks_reordered_consistently", "T5_truncated_consistently", "T6_manifest_only_edit",
               "T7_older_version_substituted", "N1_untouched"]


def asset_experiment(rng):
    res = {k: {c: 0 for c in ["single", "no_meta", "no_mf", "full"]} for k in ASSET_KINDS}
    reasons = {k: Counter() for k in ASSET_KINDS}
    for i in range(TRIALS):
        v1 = make_asset(rng, 1000 + i)
        v2 = make_asset(rng, 1000 + i, prev=v1["anchor"]["full"])
        for kind in ASSET_KINDS:
            t = tamper(kind, v2, rng, older=v1)
            for cfg in ["single", "no_meta", "no_mf"]:
                res[kind][cfg] += (not verify(cfg, t))
            ok, reason = verify("full", t)
            res[kind]["full"] += (not ok)
            reasons[kind][reason] += 1
    return res, {k: dict(v) for k, v in reasons.items()}


# ── audit side ─────────────────────────────────────────────────────
def build_chain(rng, n_events=260, batch=100):
    ch = AuditChain()
    anchored = []                                    # what the AuditAnchor contract would hold
    for i in range(n_events):
        ch.append(actor_did="did:%d" % rng.integers(50), action=["read", "write", "transfer"][rng.integers(3)],
                  decision=["ALLOW", "STEP_UP", "BLOCK"][rng.integers(3)], resource=str(int(rng.integers(500))),
                  risk_score=int(rng.integers(100)))
        if (i + 1) % batch == 0:
            ch.seal(lambda root, count: anchored.append((root, count)))
    return ch, anchored                              # 200 sealed, 60 unsealed


def rehash_from(ch, start):
    """Adversary with database control recomputes every hash from `start` onward."""
    from app.qil.ladder import audit_event_hash
    prev = ch._events[start - 1].hash if start > 0 else ""
    for k in range(start, len(ch._events)):
        ev = ch._events[k]
        ev.seq = k + 1
        payload = {"seq": ev.seq, "ts": ev.ts, "actor": ev.actor_did, "action": ev.action, "resource": ev.resource,
                   "decision": ev.decision, "reasons": ev.reason_codes, "risk": ev.risk_score, "band": ev.band,
                   "ctx": ev.context_hash}
        ev.prev_hash = prev; ev.hash = audit_event_hash(payload, prev); prev = ev.hash


def seal_check(ch, anchored):
    """Recompute each sealed batch root from stored rows and compare with the anchored roots/counts."""
    pos = 0
    for root, count in anchored:
        batch = ch._events[pos:pos + count]
        if len(batch) != count or merkle_root([e.hash for e in batch]) != root:
            return False
        pos += count
    return True


AUDIT_KINDS = ["A1_sealed_event_modified", "A2_sealed_event_modified_and_rehashed", "A3_sealed_event_deleted_and_rehashed",
               "A4_event_inserted_in_sealed_range_and_rehashed", "A5_sealed_events_reordered", "A6_forged_membership_proof",
               "A7_unsealed_tail_truncated", "A8_unsealed_event_modified_and_rehashed", "N2_untouched"]


def audit_experiment(rng):
    res = {k: {"chain_only": 0, "chain_plus_seals": 0} for k in AUDIT_KINDS}
    for _ in range(TRIALS):
        base, anchored = build_chain(rng)
        for kind in AUDIT_KINDS:
            ch = copy.copy(base); ch._events = copy.deepcopy(base._events); ch._seals = list(base._seals)
            proof_bad = False
            j = int(rng.integers(5, 195))
            if kind == "A1_sealed_event_modified":
                ch._events[j].decision = "ALLOW" if ch._events[j].decision != "ALLOW" else "BLOCK"
            elif kind == "A2_sealed_event_modified_and_rehashed":
                ch._events[j].risk_score = (ch._events[j].risk_score + 1) % 100; rehash_from(ch, j)
            elif kind == "A3_sealed_event_deleted_and_rehashed":
                del ch._events[j]; rehash_from(ch, j)
            elif kind == "A4_event_inserted_in_sealed_range_and_rehashed":
                e = copy.deepcopy(ch._events[j]); e.action = "forged"; ch._events.insert(j, e); rehash_from(ch, j)
            elif kind == "A5_sealed_events_reordered":
                ch._events[j], ch._events[j + 1] = ch._events[j + 1], ch._events[j]
            elif kind == "A6_forged_membership_proof":
                batch = base._events[0:100]
                fake = sha256_hex(b"forged-event-%d" % j)
                proof = merkle_proof([e.hash for e in batch], j % 100)
                proof_bad = not verify_merkle_proof(fake, proof, anchored[0][0])
            elif kind == "A7_unsealed_tail_truncated":
                del ch._events[-int(rng.integers(1, 40)):]
            elif kind == "A8_unsealed_event_modified_and_rehashed":
                k = int(rng.integers(205, 255)); ch._events[k].decision = "ALLOW-forged"; rehash_from(ch, k)
            chain_ok = ch.verify_chain()[0]
            seals_ok = seal_check(ch, anchored)
            if kind == "A6_forged_membership_proof":
                res[kind]["chain_only"] += 0            # a bare hash chain offers no third-party membership check
                res[kind]["chain_plus_seals"] += proof_bad
            else:
                res[kind]["chain_only"] += (not chain_ok)
                res[kind]["chain_plus_seals"] += (not chain_ok) or (not seals_ok)
    return res


def main():
    rng = np.random.default_rng(2026)
    assets, reasons = asset_experiment(rng)
    audit = audit_experiment(rng)
    out = {"trials_per_class": TRIALS, "block_size": BLOCK_SIZE, "asset_detected": assets,
           "full_ladder_first_failing_layer": reasons, "audit_detected": audit}
    json.dump(out, open("results/qil_tamper_results.json", "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
