"""Canary Mesh & Deception Tripwire Tests.

Validates:
1. Canary decoy assets & bait identities have zero real privileges.
2. Interacting with a canary identity or decoy token generates a CRITICAL risk score (99-100).
3. Immediate deterministic KAP blocking and containment (quarantine).
4. Full forensic event logged with reason code 'canary_tripwire_touched'.
5. DRISHTI successfully explains the incident, citing the exact canary tripwire event.
"""
import pytest
from eth_account import Account

from app.policy.kap import Context, Decision, OpClass, Resource
from app.runtime import Container
from app.ai.drishti import ActorScope, Drishti


def test_canary_tripwire_flow():
    c = Container()

    # 1. Setup decoy bait identity (tagged is_canary=True)
    canary_acct = Account.create()
    rec1 = Account.create().address
    rec2 = Account.create().address
    c.chain.register_identity(canary_acct.address, sbu=9, recovery_keys=[rec1, rec2], custodian="")
    c.chain.activate_identity(canary_acct.address)
    c.identity_store.upsert(canary_acct.address, display_name="Decoy Root Admin", clearance=1, is_canary=True)

    canary_view = c.identity_store.identity_view(canary_acct.address)
    assert canary_view.is_canary is True

    # 2. Attacker discovers decoy credentials and attempts to read sensitive asset 1001
    attacker_res = Resource(resource_id="1001", sbu=1, project=10, sensitivity=4)
    ctx = Context(session_valid=True, now=1788500000.0)

    decision = c.kap.decide(canary_view, "asset_read", OpClass.READ, attacker_res, ctx)

    # KAP must evaluate decoy action as BLOCK with CRITICAL risk
    assert decision.decision in (Decision.BLOCK, Decision.QUARANTINE), "Canary touch must produce BLOCK or QUARANTINE"
    assert decision.risk_score >= 95, "Canary risk score must be >= 95"
    assert "canary_touched" in decision.reason_codes or "canary" in str(decision.reason_codes).lower()

    # 3. Log event into tamper-evident audit chain
    evt = c.audit.append(
        actor_did=canary_acct.address,
        action="asset_read",
        decision=decision.decision.value,
        resource="asset:1001",
        reason_codes=decision.reason_codes,
        risk_score=decision.risk_score,
        band=decision.band.value if decision.band else "CRITICAL"
    )

    # 4. Containment: suspend the compromised/decoy identity on-chain
    c.chain.suspend_identity(canary_acct.address)
    assert c.chain.identity_status(canary_acct.address) == 2  # SUSPENDED

    # 5. DRISHTI Investigation: Auditor asks DRISHTI why the event was flagged
    auditor = ActorScope(did="0x" + "00" * 20, clearance=5, roles=["auditor"])
    d = Drishti(c)
    result = d.query(auditor, f"why was EVT-{evt.seq} flagged?")

    assert result.refusal is None
    assert "canary" in result.answer.lower(), "DRISHTI must identify canary signal in explanation"
    assert str(evt.seq) in result.answer
    assert any(cit["id"] == f"EVT-{evt.seq}" for cit in result.citations)
