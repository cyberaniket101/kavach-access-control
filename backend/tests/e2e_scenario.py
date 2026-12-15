"""One scripted scenario for the whole system, run against any ChainBackend.

The same steps run against the in-memory mirror, against contracts deployed on a
single-node development chain (anvil) and against a multi-validator Besu QBFT network.
Every step records whether the chain accepted or refused it, so the traces from two
backends can be compared step by step (a differential test of the mirror against the
contracts). On a real chain the scenario also checks what only a chain can show:
who is allowed to submit which transaction.

The scenario uses the public service objects (Container, AssetService, AuditChain, KAP)
exactly as the API layer does; nothing below reaches into a contract directly except
through the ChainBackend protocol.
"""
from __future__ import annotations

import copy
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from eth_account import Account

from app.assets.service import AssetMeta, _iso_now, _meta_dict_from
from app.chain.backend import (
    TIER_ESCALATION, TIER_OPERATIONAL, TIER_RECOVERY, ChainBackend, ChainError,
    intent_signable, recovery_signable,
)
from app.policy.kap import Context, Decision, OpClass, Resource
from app.qil.ladder import audit_event_hash, build_manifest, h1_of, h3_of
from app.runtime import Container


@dataclass
class Env:
    kind: str                                   # "mirror" | "anvil" | "besu-qbft"
    container: Container
    chain: ChainBackend                         # the policy service's chain handle (relayer)
    gov: ChainBackend                           # governance handle (same object for the mirror)
    timelock: int                               # recovery and S4 timelock in seconds
    settle: float                               # extra wait after a timelock (block time)
    holder_transfer: Callable[[Any, int, str], None]   # ERC-721 transfer sent by the holder
    as_key: Callable[[Any], ChainBackend] | None = None  # handle acting with another key (real chain)
    id_base: int = 0
    after_wait: Callable[[], None] = lambda: None       # e.g. mine a block on an automining dev chain

    def wait_timelock(self) -> None:
        time.sleep(self.timelock + self.settle)
        self.after_wait()


@dataclass
class Trace:
    steps: list[tuple[str, str]] = field(default_factory=list)       # (step, "ok" | "refused")
    reasons: dict[str, str] = field(default_factory=dict)
    checks: int = 0

    def ok(self, name: str, fn: Callable[[], Any]) -> Any:
        try:
            out = fn()
        except ChainError as e:
            raise AssertionError(f"{name}: expected success, chain refused with {e.reason!r}") from e
        self.steps.append((name, "ok"))
        return out

    def refused(self, name: str, fn: Callable[[], Any], *reasons: str) -> str:
        try:
            fn()
        except ChainError as e:
            if reasons and e.reason not in reasons:
                raise AssertionError(f"{name}: refused with {e.reason!r}, expected one of {reasons}") from e
            self.steps.append((name, "refused"))
            self.reasons[name] = e.reason
            return e.reason
        raise AssertionError(f"{name}: expected the chain to refuse, but it accepted")

    def check(self, cond: bool, what: str) -> None:
        self.checks += 1
        assert cond, what


def _sig(account, signable) -> bytes:
    return bytes(account.sign_message(signable).signature)


def run_scenario(env: Env) -> Trace:
    t = Trace()
    c, chain, gov = env.container, env.chain, env.gov
    A1, A2, A3, A4, A5, A6 = (env.id_base + i for i in range(1, 7))

    alice, alice_esc, custodian = Account.create(), Account.create(), Account.create()
    alice_rec = [Account.create() for _ in range(3)]
    bob, carol, mallory = Account.create(), Account.create(), Account.create()
    bob_rec = [Account.create() for _ in range(3)]
    carol_rec = [Account.create() for _ in range(3)]
    a, b = alice.address, bob.address

    # ── A. identities ────────────────────────────────────────────────
    t.ok("register alice", lambda: chain.register_identity(a, 1, [r.address for r in alice_rec], custodian.address))
    t.ok("activate alice", lambda: chain.activate_identity(a))
    t.refused("register alice twice",
              lambda: chain.register_identity(a, 1, [Account.create().address for _ in range(3)], ""),
              "already_registered", "exists")
    t.ok("register bob", lambda: chain.register_identity(b, 1, [r.address for r in bob_rec], ""))
    t.ok("activate bob", lambda: chain.activate_identity(b))
    t.ok("register carol (left provisioned)",
         lambda: chain.register_identity(carol.address, 1, [r.address for r in carol_rec], ""))
    t.ok("governance adds alice's escalation wallet", lambda: gov.add_wallet(a, alice_esc.address, TIER_ESCALATION))
    t.refused("add a second operational wallet",
              lambda: gov.add_wallet(a, Account.create().address, TIER_OPERATIONAL), "bad_tier")
    t.refused("single-party key rotation", lambda: chain.rotate_operational_key(a, mallory.address),
              "rotation_requires_recovery")
    t.check(chain.identity_status(a) == 1 and chain.identity_status(carol.address) == 0, "status after registration")
    t.check(chain.identity_status(mallory.address) == -1, "unregistered identity reports -1")
    t.check(chain.is_wallet_tier(a, a, TIER_OPERATIONAL), "anchor is the operational wallet")
    t.check(chain.is_wallet_tier(alice_esc.address, a, TIER_ESCALATION), "escalation wallet tier")
    t.check(chain.is_wallet_tier(alice_rec[0].address, a, TIER_RECOVERY), "recovery wallet tier")
    t.check(not chain.is_wallet_tier(alice_esc.address, b, TIER_ESCALATION), "wallet is bound to one identity")
    t.check(chain.custodian_of(a).lower() == custodian.address.lower(), "custodian recorded")
    c.identity_store.upsert(a, display_name="alice", clearance=4)
    c.identity_store.upsert(b, display_name="bob", clearance=4)

    # ── B. assets, QIL and versions ──────────────────────────────────
    def meta(asset_id, sens, owner=a, soulbound=False):
        return AssetMeta(asset_id=asset_id, asset_type=0, sensitivity=sens, sbu=1, project=7, owner=owner,
                         mime="application/octet-stream", display_name=f"asset-{asset_id}", soulbound=soulbound)

    content = b"design revision A " * 64
    v1 = t.ok("register S2 asset", lambda: c.assets.register_asset(meta(A1, 2), content, actor=a))
    t.check(chain.asset_head(A1) == v1["h3"], "anchored head equals the H3 the service computed")
    t.check(c.assets.verify(A1)["integrity_ok"], "fresh asset verifies")
    t.check(c.assets.read(A1, actor=a)[1] == content, "read returns the plaintext")
    t.refused("asset for a provisioned owner",
              lambda: c.assets.register_asset(meta(A6, 2, owner=carol.address), b"x", actor=a), "owner_inactive")
    t.refused("asset with sensitivity 6", lambda: c.assets.register_asset(meta(A6, 6), b"x", actor=a),
              "bad_sensitivity")
    t.refused("duplicate asset id", lambda: chain.register_asset(A1, v1["h3"], "0x" + "11" * 32, 0, 2, 1, 7, a),
              "asset_exists")

    rec = c.assets._assets[A1]
    blob, manifest_raw = c.blobs.get(rec["ct_ref"]), c.blobs.get(rec["mf_ref"])
    # (1) storage corruption: one ciphertext byte flipped
    c.blobs.put(rec["ct_ref"], blob[:40] + bytes([blob[40] ^ 1]) + blob[41:])
    v = c.assets.verify(A1)
    t.check(not v["layers"]["L1_content"] and not v["integrity_ok"], "ciphertext flip is caught at L1")
    c.blobs.put(rec["ct_ref"], blob)
    # (2) adaptive attacker with full off-chain control: new ciphertext, recomputed manifest,
    #     recomputed H1/H2/H3 in the service database. Only the chain still disagrees.
    saved = copy.deepcopy(rec)
    forged = blob[:12] + bytes(x ^ 0x5A for x in blob[12:])
    f_manifest, f_h2 = build_manifest(str(A1), rec["version"], forged, rec["meta"]["mime"], _iso_now())
    f_h1 = h1_of(forged)
    c.blobs.put(rec["ct_ref"], forged)
    c.blobs.put(rec["mf_ref"], f_manifest.canonical().encode())
    rec.update(h1=f_h1, h2=f_h2, h3=h3_of(f_h1, f_h2, _meta_dict_from(rec["meta"]), rec["prev_version_h3"]))
    v = c.assets.verify(A1)
    t.check(v["layers"]["L1_content"] and v["layers"]["L2_storage"], "rewritten off-chain copies agree with each other")
    t.check(not v["layers"]["L3_chain_anchor"] and not v["integrity_ok"], "the on-chain anchor exposes the rewrite")
    t.check(c.assets.read(A1, actor=a) is None, "read refuses to decrypt a tampered asset")
    t.check(chain.asset_info(A1).status == "locked", "tamper detection locked the asset on-chain")
    c.blobs.put(rec["ct_ref"], blob)
    c.blobs.put(rec["mf_ref"], manifest_raw)
    c.assets._assets[A1] = saved
    t.refused("new version while locked", lambda: c.assets.add_version(A1, b"v2", actor=a), "asset_locked")
    t.ok("unlock after the incident", lambda: chain.unlock_asset(A1))
    t.check(c.assets.verify(A1)["integrity_ok"], "restored asset verifies again")

    content2 = b"design revision B " * 64
    old_record = copy.deepcopy(c.assets._assets[A1])
    v2 = t.ok("add version 2", lambda: c.assets.add_version(A1, content2, actor=a))
    t.check(chain.asset_head(A1) == v2["h3"] and chain.asset_info(A1).h3 == v1["h3"], "head moved, first anchor kept")
    t.check(c.assets.read(A1, actor=a)[1] == content2, "version 2 is served")
    new_record = c.assets._assets[A1]
    c.assets._assets[A1] = old_record                      # rollback to a complete, valid old version
    v = c.assets.verify(A1)
    t.check(v["layers"]["L1_content"] and v["layers"]["L2_storage"] and not v["layers"]["L3_chain_anchor"],
            "rollback to an older version is caught at L3 only")
    c.assets._assets[A1] = new_record

    # ── C. policy decisions read identity status from the chain ──────
    res = Resource(resource_id=str(A1), sbu=1, project=7, sensitivity=2)

    def decide(who):
        return c.kap.decide(c.identity_store.identity_view(who), "asset_read", OpClass.READ, res,
                            Context(now=time.time(), session_valid=True))

    t.check(decide(b).decision != Decision.BLOCK, "active identity passes the policy stages")
    t.ok("suspend bob", lambda: chain.suspend_identity(b))
    d = decide(b)
    t.check(d.decision == Decision.BLOCK and "identity_suspended" in d.reason_codes,
            "suspension on-chain blocks the next policy decision")
    t.refused("suspend twice", lambda: chain.suspend_identity(b), "bad_status")
    t.ok("reinstate bob", lambda: chain.reinstate_identity(b))
    t.check(decide(b).decision != Decision.BLOCK, "reinstated identity passes again")

    # ── D. tokens: standard path ─────────────────────────────────────
    t.ok("mint S2 token to alice", lambda: chain.mint_nft(A1, a, False))
    t.refused("mint for an unregistered asset", lambda: chain.mint_nft(env.id_base + 99, a, False))
    t.refused("mint the same token twice", lambda: chain.mint_nft(A1, a, False))
    t.ok("holder transfers S2 token", lambda: env.holder_transfer(alice, A1, b))
    t.check(chain.nft_owner(A1) == b.lower(), "S2 token moved to bob")
    t.ok("suspend bob (holder)", lambda: chain.suspend_identity(b))
    t.refused("transfer by a suspended holder", lambda: env.holder_transfer(bob, A1, a), "inactive_identity")
    t.ok("reinstate bob (holder)", lambda: chain.reinstate_identity(b))
    t.ok("lock asset", lambda: chain.lock_asset(A1))
    t.refused("transfer of a locked asset", lambda: env.holder_transfer(bob, A1, a), "asset_locked")
    t.ok("unlock asset", lambda: chain.unlock_asset(A1))
    t.ok("register soulbound asset", lambda: c.assets.register_asset(meta(A2, 1, soulbound=True), b"badge", actor=a))
    t.ok("mint soulbound token", lambda: chain.mint_nft(A2, a, True))
    t.refused("transfer a soulbound token", lambda: env.holder_transfer(alice, A2, b), "soulbound")
    t.check(chain.is_soulbound(A2) and chain.nft_owner(A2) == a.lower(), "soulbound token stayed")

    # ── E. dual control (S3) ─────────────────────────────────────────
    t.ok("register S3 asset", lambda: c.assets.register_asset(meta(A3, 3), b"S3 payload", actor=a))
    t.ok("mint S3 token", lambda: chain.mint_nft(A3, a, False))
    t.refused("S3 token on the standard path", lambda: env.holder_transfer(alice, A3, b), "dual_control_required")
    deadline = int(time.time()) + 3600

    def intent(asset_id, nonce, dl=deadline):
        return intent_signable(asset_id, a, b, nonce, dl, chain.chain_id, chain.nft_verifying)

    s = intent(A3, 1)
    good = (_sig(alice_esc, s), _sig(custodian, s))
    dual = lambda h, k, n=1, dl=deadline: chain.execute_dual_control(A3, a, b, n, dl, h, k)  # noqa: E731
    t.refused("holder signs with the operational key", lambda: dual(_sig(alice, s), good[1]), "holder_not_escalation")
    t.refused("custodian signature from another key", lambda: dual(good[0], _sig(mallory, s)), "custodian_mismatch")
    t.refused("escalation key signs both parts", lambda: dual(good[0], good[0]), "custodian_mismatch")
    t.refused("signatures for a different recipient",
              lambda: chain.execute_dual_control(A3, a, mallory.address, 1, deadline, *good),
              "holder_not_escalation")
    past = int(time.time()) - 600
    sp = intent(A3, 1, past)
    t.refused("expired intent", lambda: dual(_sig(alice_esc, sp), _sig(custodian, sp), 1, past), "expired")
    t.ok("lock S3 asset", lambda: chain.lock_asset(A3))
    t.refused("dual control on a locked asset", lambda: dual(*good), "asset_locked")
    t.ok("unlock S3 asset", lambda: chain.unlock_asset(A3))
    t.ok("suspend alice", lambda: chain.suspend_identity(a))
    t.refused("dual control for a suspended holder", lambda: dual(*good), "inactive_identity")
    t.ok("reinstate alice", lambda: chain.reinstate_identity(a))
    t.ok("dual-control transfer", lambda: dual(*good))
    t.check(chain.nft_owner(A3) == b.lower(), "S3 token moved to bob")
    t.refused("replay the same intent", lambda: dual(*good), "replay", "not_owner")

    # ── F. S4: dual control plus timelock ────────────────────────────
    t.ok("register S4 asset", lambda: c.assets.register_asset(meta(A4, 4), b"S4 payload", actor=a))
    t.ok("mint S4 token", lambda: chain.mint_nft(A4, a, False))
    s4 = intent(A4, 2)
    g4 = (_sig(alice_esc, s4), _sig(custodian, s4))
    t.refused("S4 execute without scheduling", lambda: chain.execute_dual_control(A4, a, b, 2, deadline, *g4), "s4_timelock")
    t.refused("S3 asset cannot use the S4 schedule", lambda: chain.schedule_s4(A3, a, b, 2, deadline, *g4),
              "not_dual_control", "not_s4")
    t.ok("schedule S4 transfer", lambda: chain.schedule_s4(A4, a, b, 2, deadline, *g4))
    t.refused("S4 execute before the timelock", lambda: chain.execute_dual_control(A4, a, b, 2, deadline, *g4), "s4_timelock")
    env.wait_timelock()
    t.ok("S4 execute after the timelock", lambda: chain.execute_dual_control(A4, a, b, 2, deadline, *g4))
    t.check(chain.nft_owner(A4) == b.lower(), "S4 token moved to bob")

    # ── G. stolen operational key: containment and 2-of-3 recovery ───
    t.ok("suspend alice (key stolen)", lambda: chain.suspend_identity(a))
    new_key = Account.create()
    rs = recovery_signable(a, new_key.address, 0, deadline, chain.chain_id, chain.did_verifying)
    r1, r2 = _sig(alice_rec[0], rs), _sig(alice_rec[2], rs)
    init = lambda sigs: chain.initiate_recovery(a, new_key.address, deadline, sigs)  # noqa: E731
    t.refused("recovery with one signature", lambda: init([r1]), "threshold_not_met")
    t.refused("recovery with one signature repeated", lambda: init([r1, r1, r1]), "threshold_not_met")
    t.refused("recovery signed by non-recovery keys", lambda: init([_sig(mallory, rs), _sig(alice, rs)]), "threshold_not_met")
    t.refused("recovery signed by another identity's recovery keys",
              lambda: init([_sig(bob_rec[0], rs), _sig(bob_rec[1], rs)]), "threshold_not_met")
    _tx, nonce_used = t.ok("recovery with two distinct recovery keys", lambda: init([r1, r2]))
    exe = lambda: chain.execute_recovery(a, new_key.address, deadline, nonce_used)  # noqa: E731
    t.refused("recovery execute before the timelock", exe, "timelock_not_elapsed")
    env.wait_timelock()
    t.ok("recovery execute after the timelock", exe)
    t.check(not chain.is_wallet_tier(a, a, TIER_OPERATIONAL), "stolen key lost the operational tier")
    t.check(chain.is_wallet_tier(new_key.address, a, TIER_OPERATIONAL), "new key holds the operational tier")
    t.check(chain.identity_status(a) == 2, "recovery does not lift the suspension")
    t.refused("recovery execute replayed", exe, "unknown_recovery_tx")
    t.refused("old recovery signatures reused", lambda: init([r1, r2]), "threshold_not_met")
    t.ok("reinstate alice after recovery", lambda: chain.reinstate_identity(a))
    t.check(chain.identity_status(a) == 1, "alice active again")

    # ── H. audit: seals, membership, reconciliation ──────────────────
    audit = c.audit
    n1 = len(audit.unsealed_events())
    t.check(n1 >= 8, "the scenario produced audit events")
    seal1 = t.ok("seal batch 1", c.seal_audit)
    t.check(chain.seal_root(seal1.index) == (seal1.merkle_root, n1), "anchored root and count match the local seal")
    for seq in (1, n1 // 2, n1):
        p = audit.membership_proof(seq)
        t.check(chain.verify_membership(p["seal_index"], p["event_hash"], p["proof"]), f"membership of event {seq}")
    p = audit.membership_proof(2)
    t.check(not chain.verify_membership(p["seal_index"], "0x" + "ab" * 32, p["proof"]), "forged leaf is rejected")
    t.refused("membership against a seal that does not exist",
              lambda: chain.verify_membership(seal1.index + 50, p["event_hash"], p["proof"]), "bad_proof")
    t.refused("anchor the same root twice", lambda: chain.anchor_seal(seal1.merkle_root, n1), "root_already_anchored")
    t.refused("anchor an empty root", lambda: chain.anchor_seal("0x" + "00" * 32, 1), "empty_root")
    for i in range(5):
        audit.append(actor_did=a, action="asset_read", decision="ALLOW", resource=str(A1), risk_score=10 + i)
    seal2 = t.ok("seal batch 2", c.seal_audit)
    t.check(chain.seal_root(seal2.index) == (seal2.merkle_root, 5), "second seal anchored")
    t.check(chain.seal_root(seal2.index + 1) is None, "no third seal")
    t.check(audit.verify_chain() == (True, 0) and audit.verify_seals(chain.seal_root) == (True, 0), "untouched log verifies")

    # database-level rewrite of a sealed event, with every later hash recomputed
    snapshot = copy.deepcopy(audit._events)
    k = 3
    audit._events[k - 1].decision = "ALLOW" if audit._events[k - 1].decision != "ALLOW" else "DENY"
    prev = audit._events[k - 2].hash
    for ev in audit._events[k - 1:]:
        ev.prev_hash = prev
        ev.hash = audit_event_hash({
            "seq": ev.seq, "ts": ev.ts, "actor": ev.actor_did, "action": ev.action, "resource": ev.resource,
            "decision": ev.decision, "reasons": ev.reason_codes, "risk": ev.risk_score, "band": ev.band,
            "ctx": ev.context_hash}, prev)
        prev = ev.hash
    t.check(audit.verify_chain() == (True, 0), "the bare hash chain accepts a fully rehashed rewrite")
    t.check(audit.verify_seals(chain.seal_root) == (False, 1), "reconciliation with the anchored root exposes it")
    p = audit.membership_proof(k)
    t.check(not chain.verify_membership(p["seal_index"], p["event_hash"], p["proof"]),
            "the rewritten event has no valid membership proof")
    audit._events[:] = snapshot
    t.check(audit.verify_seals(chain.seal_root) == (True, 0), "restored log verifies")

    # the residual: events after the last seal are not protected by any anchor
    tail = audit.append(actor_did=a, action="asset_read", decision="DENY", resource=str(A3), reason_codes=["x"])
    tail.decision = "ALLOW"
    tail.hash = audit_event_hash({
        "seq": tail.seq, "ts": tail.ts, "actor": tail.actor_did, "action": tail.action, "resource": tail.resource,
        "decision": tail.decision, "reasons": tail.reason_codes, "risk": tail.risk_score, "band": tail.band,
        "ctx": tail.context_hash}, tail.prev_hash)
    t.check(audit.verify_chain() == (True, 0) and audit.verify_seals(chain.seal_root) == (True, 0),
            "an unsealed event can be rewritten without detection (documented limit)")

    # ── I. who may submit what (real chains only) ────────────────────
    if env.as_key is not None:
        from web3 import Web3

        relayer_only = chain            # the policy service's key: operational roles, no governance
        t.refused("relayer adds a wallet", lambda: relayer_only.add_wallet(b, Account.create().address, TIER_ESCALATION),
                  "access_control_unauthorized_account")
        t.refused("relayer revokes a wallet", lambda: relayer_only.revoke_wallet(a, alice_esc.address),
                  "access_control_unauthorized_account")
        r = relayer_only.r
        admin_calls = {
            "relayer shortens recovery timelocks": r.did.functions.setRecoveryTimelocks(0, 0),
            "relayer shortens the S4 timelock": r.nft.functions.setS4Timelock(0),
            "relayer pauses the identity registry": r.did.functions.pause(),
            "relayer pauses the asset registry": r.assets.functions.pause(),
            "relayer grants itself governance": r.did.functions.grantRole(
                r.did.functions.GOVERNANCE_ROLE().call(), r.account.address),
            "relayer grants itself the sealer admin": r.audit.functions.grantRole(
                r.audit.functions.DEFAULT_ADMIN_ROLE().call(), r.account.address),
        }
        for name, fn in admin_calls.items():
            t.refused(name, lambda fn=fn: r._send(fn), "access_control_unauthorized_account")
        t.refused("relayer moves a holder's S2 token", lambda: relayer_only.transfer(A1, b, a),
                  "erc721_insufficient_approval")
        t.refused("relayer moves an S3 token without signatures",
                  lambda: relayer_only.execute_dual_control(A3, b, a, 9, deadline, b"\x01" * 65, b"\x02" * 65))

        stranger = env.as_key(mallory)   # a key with no role at all
        zero = "0x" + "00" * 20
        t.refused("stranger registers an identity",
                  lambda: stranger.register_identity(Account.create().address, 1,
                                                     [Account.create().address for _ in range(3)], zero),
                  "access_control_unauthorized_account")
        t.refused("stranger suspends alice", lambda: stranger.suspend_identity(a), "access_control_unauthorized_account")
        t.refused("stranger anchors an asset", lambda: stranger.register_asset(A5, "0x" + "22" * 32, "0x" + "33" * 32, 0, 2, 1, 7, a),
                  "access_control_unauthorized_account")
        t.refused("stranger replaces a version head", lambda: stranger.add_asset_version(A1, "0x" + "44" * 32, "0x" + "33" * 32),
                  "access_control_unauthorized_account")
        t.refused("stranger locks an asset", lambda: stranger.lock_asset(A1), "access_control_unauthorized_account")
        t.refused("stranger mints a token", lambda: stranger.mint_nft(A4, mallory.address, False),
                  "access_control_unauthorized_account")
        t.refused("stranger anchors a seal", lambda: stranger.anchor_seal("0x" + "55" * 32, 3),
                  "access_control_unauthorized_account")
        t.check(Web3.to_checksum_address(chain.nft_owner(A1)) == b, "no unauthorized call changed ownership")
        t.check(chain.seal_root(seal2.index + 1) is None, "no unauthorized seal was anchored")

    return t
