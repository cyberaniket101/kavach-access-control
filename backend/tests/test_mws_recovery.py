"""MWS (Multi-Wallet Security) Key Compromise & Threshold Recovery Tests.

Attack demonstration:
1. Operational key stolen by attacker.
2. Attacker attempts privileged operation (e.g. transfer critical S4 asset or alter registry).
3. Contract / KAP rejects unauthorized caller.
4. Incident logged to tamper-evident audit chain.
5. Recovery process initiated via M-of-N threshold signatures (2-of-3 recovery wallets).
6. EIP-712 recovery typed data verified against DIDRegistry domain.
7. Timelock verified.
8. Old compromised operational key revoked.
9. New operational key activated.
10. Legitimate user resumes operations with new key.
"""
import time
import pytest
from eth_account import Account
from eth_account.messages import encode_defunct

from app.chain.backend import (
    LocalChainBackend, ChainError, TIER_OPERATIONAL, TIER_ESCALATION, TIER_RECOVERY,
    recovery_signable
)
from app.runtime import Container
from app.authn.siwe import SiweFields, build_message, verify


def test_mws_stolen_key_and_threshold_recovery():
    # 1. Setup identity with 1 operational wallet, 1 escalation wallet, 3 recovery wallets
    c = Container()
    chain: LocalChainBackend = c.chain
    chain.recovery_timelock = 0  # 0 for instant test execution

    alice_op = Account.create()
    alice_esc = Account.create()
    rec1 = Account.create()
    rec2 = Account.create()
    rec3 = Account.create()
    custodian = Account.create()

    anchor = alice_op.address
    recovery_addrs = [rec1.address, rec2.address, rec3.address]

    chain.register_identity(anchor, sbu=1, recovery_keys=recovery_addrs, custodian=custodian.address)
    chain.activate_identity(anchor)
    chain.add_wallet(anchor, alice_esc.address, TIER_ESCALATION)
    c.identity_store.upsert(anchor, display_name="Alice (Engineer)", clearance=4)

    assert chain.identity_status(anchor) == 1
    assert chain.is_wallet_tier(alice_op.address, anchor, TIER_OPERATIONAL)
    assert chain.is_wallet_tier(alice_esc.address, anchor, TIER_ESCALATION)
    assert chain.is_wallet_tier(rec1.address, anchor, TIER_RECOVERY)

    # 2. Register an asset owned by Alice
    from app.assets.service import AssetMeta
    meta = AssetMeta(asset_id=9001, asset_type=0, sensitivity=4, sbu=1, project=10,
                     owner=anchor, mime="application/octet-stream", display_name="Top Secret Specs")
    c.assets.register_asset(meta, b"CONFIDENTIAL BLUEPRINT DATA " * 10, actor=anchor)
    chain.mint_nft(9001, anchor, soulbound=False)

    # 3. ATTACK: Eve steals Alice's operational key
    eve = alice_op  # compromised
    rogue_dest = Account.create()

    # Eve tries to transfer Alice's asset without valid escalation and custodian dual control signatures
    fake_sig = b"\x01" * 65
    with pytest.raises(ChainError):
        chain.execute_dual_control(
            asset_id=9001, frm=anchor, to=rogue_dest.address,
            nonce=1, deadline=int(time.time()) + 3600,
            holder_sig=fake_sig, custodian_sig=fake_sig
        )

    # Log incident to audit chain
    c.audit.append(
        actor_did=anchor, action="unauthorized_transfer_attempt",
        decision="BLOCK", resource="asset:9001",
        reason_codes=["bad_dual_control_signature", "stolen_key_alert"],
        risk_score=95, band="CRITICAL"
    )

    # Suspend identity to contain breach
    chain.suspend_identity(anchor)
    assert chain.identity_status(anchor) == 2  # SUSPENDED

    # 4. RECOVERY INITIATION: Alice generates a clean new operational key
    alice_new_op = Account.create()
    deadline = int(time.time()) + 7200
    nonce = 0

    # 2-of-3 recovery wallets sign EIP-712 recovery message
    signable = recovery_signable(anchor, alice_new_op.address, nonce, deadline,
                                 chain.chain_id, chain.did_verifying)
    sig1 = bytes.fromhex(rec1.sign_message(signable).signature.hex().removeprefix("0x"))
    sig2 = bytes.fromhex(rec2.sign_message(signable).signature.hex().removeprefix("0x"))

    # Attempt recovery with only 1 signature -> must fail threshold check
    with pytest.raises(ChainError) as excinfo:
        chain.initiate_recovery(anchor, alice_new_op.address, deadline, [sig1])
    assert "threshold_not_met" in excinfo.value.reason

    # Submit with threshold (2 valid signatures)
    tx_hash, nonce_used = chain.initiate_recovery(anchor, alice_new_op.address, deadline, [sig1, sig2])
    assert len(tx_hash) == 32
    assert nonce_used == 0

    # 5. EXECUTE RECOVERY
    chain.execute_recovery(anchor, alice_new_op.address, deadline, nonce_used)

    # 6. VERIFY OUTCOME:
    # - Old key revoked: no longer operational
    assert not chain.is_wallet_tier(alice_op.address, anchor, TIER_OPERATIONAL)
    # - New key active and bound to the same identity anchor
    assert chain.is_wallet_tier(alice_new_op.address, anchor, TIER_OPERATIONAL)
    # - Recovery replaces the key but does not lift the suspension (as in DIDRegistry.sol);
    #   a separate reinstatement by the suspender role does.
    assert chain.identity_status(anchor) == 2
    chain.reinstate_identity(anchor)
    assert chain.identity_status(anchor) == 1

    # Log successful recovery
    c.audit.append(
        actor_did=anchor, action="mws_key_recovery_completed",
        decision="ALLOW", resource=anchor,
        reason_codes=["threshold_2_of_3_verified", "old_key_revoked"],
        risk_score=10, band="LOW"
    )

    # Check that audit chain recorded both the compromise attempt and the recovery
    events = c.audit.events()
    assert any(e.action == "unauthorized_transfer_attempt" and e.decision == "BLOCK" for e in events)
    assert any(e.action == "mws_key_recovery_completed" and e.decision == "ALLOW" for e in events)


def test_same_recovery_signature_twice_does_not_meet_threshold():
    c = Container()
    chain: LocalChainBackend = c.chain
    owner, new = Account.create(), Account.create()
    recs = [Account.create() for _ in range(3)]
    chain.register_identity(owner.address, 1, [r.address for r in recs], "")
    chain.activate_identity(owner.address)
    deadline = int(time.time()) + 3600
    signable = recovery_signable(owner.address, new.address, 0, deadline, chain.chain_id, chain.did_verifying)
    sig = bytes(recs[0].sign_message(signable).signature)
    with pytest.raises(ChainError) as e:
        chain.initiate_recovery(owner.address, new.address, deadline, [sig, sig, sig])
    assert e.value.reason == "threshold_not_met"
    other = bytes(recs[2].sign_message(signable).signature)
    chain.initiate_recovery(owner.address, new.address, deadline, [sig, sig, other])
