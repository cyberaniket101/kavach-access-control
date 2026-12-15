"""Tests: SIWE authn, nonce replay protection, sessions, H4 audit chain. pytest backend/tests -q"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eth_account import Account
from eth_account.messages import encode_defunct

from app.authn.nonce import NonceStore
from app.authn.siwe import SiweFields, VerificationError, build_message, parse_message, verify
from app.authn.session import SessionManager, new_session_seed
from app.audit.chain import AuditChain
from app.qil.ladder import merkle_root


# ── SIWE ────────────────────────────────────────────────────────────

def _make_fields(**kw):
    base = dict(
        domain="localhost:3000", address="0x" + "ab" * 20, statement="Sign in to KAVACH",
        uri="https://localhost:3000", version="1", chain_id=31337,
        nonce="abcd1234efgh5678", issued_at="2026-08-28T00:00:00Z",
    )
    base.update(kw)
    return SiweFields(**base)


def test_siwe_message_roundtrip():
    f = _make_fields()
    msg = build_message(f)
    parsed = parse_message(msg)
    assert parsed is not None
    assert parsed.domain == f.domain
    assert parsed.address == f.address
    assert parsed.nonce == f.nonce
    assert parsed.chain_id == f.chain_id


def test_siwe_rejects_malformed():
    assert parse_message("garbage") is None
    assert parse_message("localhost wants you to sign in:\nshort") is None
    bad = build_message(_make_fields()).replace("Version: 1", "Version: 2")
    assert parse_message(bad) is None


def test_siwe_verify_happy_path():
    acct = Account.create()
    f = _make_fields(address=acct.address)
    msg = build_message(f)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    store = NonceStore()
    nonce, _ = store.issue(acct.address)
    f2 = _make_fields(address=acct.address, nonce=nonce)
    msg2 = build_message(f2)
    sig2 = acct.sign_message(encode_defunct(text=msg2)).signature.hex()
    out = verify(
        msg2, sig2, expected_domain="localhost:3000", expected_chain_id=31337,
        nonce_consume_fn=lambda n, a: store.consume(n, a),
    )
    assert out.address.lower() == acct.address.lower()


def test_siwe_replay_rejected():
    acct = Account.create()
    store = NonceStore()
    nonce, _ = store.issue(acct.address)
    f = _make_fields(address=acct.address, nonce=nonce)
    msg = build_message(f)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    consume = lambda n, a: store.consume(n, a)
    verify(msg, sig, expected_domain="localhost:3000", expected_chain_id=31337,
           nonce_consume_fn=consume)
    try:
        verify(msg, sig, expected_domain="localhost:3000", expected_chain_id=31337,
               nonce_consume_fn=consume)
        assert False, "replay accepted!"
    except VerificationError as e:
        assert e.reason == "nonce_invalid_or_replayed"


def test_siwe_wrong_signer_rejected():
    acct = Account.create()
    other = Account.create()
    store = NonceStore()
    nonce, _ = store.issue(acct.address)
    f = _make_fields(address=acct.address, nonce=nonce)
    msg = build_message(f)
    sig = other.sign_message(encode_defunct(text=msg)).signature.hex()
    try:
        verify(msg, sig, expected_domain="localhost:3000", expected_chain_id=31337)
        assert False, "wrong signer accepted!"
    except VerificationError as e:
        assert e.reason == "signature_mismatch"


def test_siwe_domain_mismatch_rejected():
    acct = Account.create()
    f = _make_fields(address=acct.address)
    msg = build_message(f)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    try:
        verify(msg, sig, expected_domain="evil.example", expected_chain_id=31337)
        assert False
    except VerificationError as e:
        assert e.reason == "domain_mismatch"


def test_nonce_expiry():
    store = NonceStore(ttl_seconds=1)
    nonce, _ = store.issue("0x" + "11" * 20)
    time.sleep(1.1)
    assert not store.consume(nonce, "0x" + "11" * 20)


# ── Sessions ────────────────────────────────────────────────────────

def test_session_roundtrip_and_ttl():
    mgr = SessionManager(new_session_seed(), ttl_seconds=2)
    token, exp = mgr.mint(wallet_address="0x" + "22" * 20, did_anchor="0x" + "22" * 20,
                          chain_id=31337, device_hash="devhash1")
    claims = mgr.verify(token)
    assert claims["sub"] == "0x" + "22" * 20
    assert claims["chain"] == 31337
    assert mgr.is_valid(token)
    time.sleep(2.2)
    assert not mgr.is_valid(token)


def test_session_tampered_token_rejected():
    mgr = SessionManager(new_session_seed())
    token, _ = mgr.mint(wallet_address="0x" + "33" * 20, did_anchor="0x" + "33" * 20, chain_id=1)
    assert not mgr.is_valid(token + "x")


# ── H4 audit chain ──────────────────────────────────────────────────

def test_audit_chain_hashes_link():
    c = AuditChain()
    for i in range(5):
        c.append(actor_did=f"did:{i}", action="read", decision="ALLOW", risk_score=10)
    ok, broken = c.verify_chain()
    assert ok and broken == 0


def test_audit_chain_detects_tamper():
    c = AuditChain()
    for i in range(5):
        c.append(actor_did=f"did:{i}", action="read", decision="ALLOW", risk_score=10)
    # attacker rewrites event 2's action
    c.events()[1].action = "transfer-EVIL"
    ok, broken = c.verify_chain()
    assert not ok and broken == 2


def test_audit_chain_detects_deletion():
    c = AuditChain()
    for i in range(5):
        c.append(actor_did=f"did:{i}", action="read", decision="ALLOW")
    c._events.pop(3)  # attacker deletes a row
    ok, broken = c.verify_chain()
    assert not ok


def test_seal_and_membership_proof():
    c = AuditChain()
    for i in range(6):
        c.append(actor_did=f"did:{i}", action="read", decision="ALLOW")
    rec = c.seal()
    assert rec is not None and rec.event_count == 6
    proof_bundle = c.membership_proof(4)
    assert proof_bundle is not None
    assert proof_bundle["seal_index"] == 1

    # verify the proof locally against the sealed root (sorted-pair convention)
    from app.qil.ladder import keccak256
    h = bytes.fromhex(proof_bundle["event_hash"].removeprefix("0x"))
    for p in proof_bundle["proof"]:
        sib = bytes.fromhex(p.removeprefix("0x"))
        h = keccak256(h + sib) if h < sib else keccak256(sib + h)
    assert "0x" + h.hex() == proof_bundle["merkle_root"]

    # second seal after more events
    c.append(actor_did="did:x", action="read", decision="ALLOW")
    rec2 = c.seal()
    assert rec2.index == 2 and rec2.event_count == 1
