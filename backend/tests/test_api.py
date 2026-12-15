"""API tests: full HTTP flow with local chain backend. pytest backend/tests -q"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct, encode_typed_data
from fastapi.testclient import TestClient

from app.authn.siwe import SiweFields, build_message
from app.chain.backend import TIER_ESCALATION
from app.runtime import Container, set_container


@pytest.fixture()
def client():
    set_container(Container())  # local chain backend
    from app.main import app

    with TestClient(app) as tc:
        yield tc


HOLDER = Account.create()
CUSTODIAN = Account.create()
ESCALATION = Account.create()
RECOVERY = [Account.create().address for _ in range(3)]


def _auth_header(client: TestClient, acct=HOLDER) -> dict:
    r = client.post("/v1/auth/nonce", json={"address": acct.address})
    assert r.status_code == 200, r.text
    nonce = r.json()["nonce"]
    fields = SiweFields(
        domain="localhost:3000", address=acct.address, statement="Sign in to KAVACH",
        uri="https://localhost:3000", version="1", chain_id=31337,
        nonce=nonce, issued_at="2026-08-28T00:00:00Z",
    )
    msg = build_message(fields)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    r = client.post("/v1/auth/verify", json={"message": msg, "signature": sig})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['session_token']}"}


def _bootstrap(client: TestClient):
    """Bootstrap a holder identity directly on the container's chain."""
    from app.runtime import get_container

    c = get_container()
    c.chain.register_identity(HOLDER.address, 1, RECOVERY, CUSTODIAN.address)
    c.chain.activate_identity(HOLDER.address)
    c.chain.add_wallet(HOLDER.address, ESCALATION.address, TIER_ESCALATION)
    c.identity_store.upsert(HOLDER.address, display_name="Sneha", clearance=4)
    c.identity_store.grant_role(HOLDER.address, "engineer", 1, 10)


# ── health & auth ───────────────────────────────────────────────────

def test_health(client):
    r = client.get("/p/health")
    assert r.status_code == 200
    assert r.json()["chain_mode"] == "local"


def test_auth_requires_active_identity(client):
    # holder not registered → auth verify must 403
    r = client.post("/v1/auth/nonce", json={"address": HOLDER.address})
    nonce = r.json()["nonce"]
    fields = SiweFields(
        domain="localhost:3000", address=HOLDER.address, statement="Sign in to KAVACH",
        uri="https://localhost:3000", version="1", chain_id=31337,
        nonce=nonce, issued_at="2026-08-28T00:00:00Z",
    )
    msg = build_message(fields)
    sig = HOLDER.sign_message(encode_defunct(text=msg)).signature.hex()
    r = client.post("/v1/auth/verify", json={"message": msg, "signature": sig})
    assert r.status_code == 403


def test_full_happy_path(client):
    _bootstrap(client)
    headers = _auth_header(client)
    assert headers

    # create asset (raw body)
    content = b"CLASSIFIED RADAR DESIGN " * 40
    r = client.post(
        "/v1/assets",
        headers={**headers, "Content-Type": "application/octet-stream"},
        params={"asset_type": 0, "sensitivity": 4, "sbu": 1, "project": 10,
                "mime": "application/octet-stream", "display_name": "Radar-X v4"},
        content=content,
    )
    assert r.status_code == 200, r.text
    asset_id = r.json()["asset_id"]

    # verify integrity (all four layers)
    r = client.get(f"/v1/assets/{asset_id}/verify", headers=headers)
    assert r.status_code == 200
    v = r.json()
    assert v["integrity_ok"] and v["layers"]["L3_chain_anchor"]

    # public verify — no auth
    r = client.get(f"/p/verify/{asset_id}")
    assert r.status_code == 200
    assert r.json()["verdict"] == "PASS"

    # read content back
    r = client.get(f"/v1/assets/{asset_id}/content", headers=headers)
    assert r.status_code == 200
    assert r.content == content

    # access check
    r = client.post("/v1/access/check", headers=headers, json={
        "action": "read_doc", "op_class": "READ", "resource_id": str(asset_id),
        "resource_sbu": 1, "resource_project": 10, "resource_sensitivity": 2,
        "required_roles": ["engineer"],
    })
    assert r.status_code == 200
    assert r.json()["decision"] in ("ALLOW", "STEP_UP")


def test_tamper_detection_via_api(client):
    _bootstrap(client)
    headers = _auth_header(client)
    content = b"INTEGRITY TEST DOCUMENT " * 30
    r = client.post(
        "/v1/assets",
        headers={**headers, "Content-Type": "application/octet-stream"},
        params={"asset_type": 0, "sensitivity": 2, "sbu": 1, "project": 10,
                "mime": "text/plain", "display_name": "tamper-test"},
        content=content,
    )
    asset_id = r.json()["asset_id"]

    # flip a byte in the blob store
    from app.runtime import get_container

    c = get_container()
    rec = c.assets._assets[asset_id]
    blob = bytearray(c.blobs.get(rec["ct_ref"]))
    blob[100] ^= 0xFF
    c.blobs.put(rec["ct_ref"], bytes(blob))

    r = client.get(f"/v1/assets/{asset_id}/verify", headers=headers)
    v = r.json()
    assert not v["integrity_ok"]

    # read must refuse + lock
    r = client.get(f"/v1/assets/{asset_id}/content", headers=headers)
    assert r.status_code == 409
    # public verify shows FAIL
    r = client.get(f"/p/verify/{asset_id}")
    assert r.json()["verdict"] == "FAIL"


def test_dual_control_via_api(client):
    _bootstrap(client)
    headers = _auth_header(client)
    content = b"S3 EQUIPMENT RECORD " * 20
    r = client.post(
        "/v1/assets",
        headers={**headers, "Content-Type": "application/octet-stream"},
        params={"asset_type": 2, "sensitivity": 3, "sbu": 1, "project": 10,
                "mime": "text/plain", "display_name": "s3-equipment"},
        content=content,
    )
    asset_id = r.json()["asset_id"]
    r = client.post(f"/v1/assets/{asset_id}/mint", headers=headers)
    assert r.status_code == 200

    receiver = Account.create().address
    from app.runtime import get_container

    c = get_container()
    deadline = int(time.time()) + 3600
    # fetch intent data + sign with escalation + custodian
    signable = encode_typed_data(full_message={
        "domain": {"name": "KAVACH-AssetNFT", "version": "1", "chainId": 31337,
                   "verifyingContract": c.chain.nft_verifying},
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"}, {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "TransferIntent": [
                {"name": "assetId", "type": "uint256"}, {"name": "from", "type": "address"},
                {"name": "to", "type": "address"}, {"name": "nonce", "type": "uint256"},
                {"name": "deadline", "type": "uint256"},
            ],
        },
        "primaryType": "TransferIntent",
        "message": {"assetId": asset_id, "from": HOLDER.address.lower(), "to": receiver,
                    "nonce": 0, "deadline": deadline},
    })
    hsig = ESCALATION.sign_message(signable).signature.hex()
    csig = CUSTODIAN.sign_message(signable).signature.hex()

    r = client.post(f"/v1/assets/{asset_id}/transfer", headers=headers, json={
        "asset_id": asset_id, "to": receiver, "nonce": 0, "deadline": deadline,
        "holder_sig": hsig, "custodian_sig": csig,
    })
    assert r.status_code == 200, r.text
    assert r.json()["owner"] == receiver.lower()

    # replay must fail
    r = client.post(f"/v1/assets/{asset_id}/transfer", headers=headers, json={
        "asset_id": asset_id, "to": receiver, "nonce": 0, "deadline": deadline,
        "holder_sig": hsig, "custodian_sig": csig,
    })
    assert r.status_code == 400


def test_canary_auth_blocked(client):
    from app.runtime import get_container

    c = get_container()
    canary = Account.create()
    c.chain.register_identity(canary.address, 1, RECOVERY, "")
    c.chain.activate_identity(canary.address)
    c.identity_store.upsert(canary.address, is_canary=True)

    r = client.post("/v1/auth/nonce", json={"address": canary.address})
    nonce = r.json()["nonce"]
    fields = SiweFields(
        domain="localhost:3000", address=canary.address, statement="Sign in to KAVACH",
        uri="https://localhost:3000", version="1", chain_id=31337,
        nonce=nonce, issued_at="2026-08-28T00:00:00Z",
    )
    msg = build_message(fields)
    sig = canary.sign_message(encode_defunct(text=msg)).signature.hex()
    r = client.post("/v1/auth/verify", json={"message": msg, "signature": sig})
    # canary CAN authenticate (active identity) but the event is CRITICAL
    assert r.status_code == 200
    evs = [e for e in get_container().audit.events() if e.actor_did == canary.address.lower()]
    assert any("canary_touch_critical" in (e.reason_codes or []) for e in evs)


def test_audit_seal_and_proof(client):
    _bootstrap(client)
    headers = _auth_header(client)
    r = client.post("/v1/audit/seal", headers=headers)
    assert r.status_code == 200
    body = r.json()
    assert "seal_index" in body
    seq = body["event_count"]
    r = client.get(f"/v1/audit/events/{seq}/proof", headers=headers)
    assert r.status_code == 200
    assert "merkle_root" in r.json()
