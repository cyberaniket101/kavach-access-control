"""API routers — thin HTTP layer over the services. Authority never lives here."""
from __future__ import annotations

import secrets as _secrets
import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app.authn.siwe import SiweFields, VerificationError, build_message, verify
from app.chain.backend import TIER_ESCALATION, ChainError, intent_signable
from app.policy.kap import Context, Decision, OpClass, Resource
from app.runtime import Container, get_container


# ── dependencies ────────────────────────────────────────────────────

def db(request: Request) -> Container:
    return get_container()


async def current_actor(request: Request):
    """Extract wallet from Bearer token → verify session + chain status ACTIVE."""
    c = get_container()
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(401, "missing token")
    try:
        claims = c.sessions.verify(auth.removeprefix("Bearer ").strip())
    except Exception:
        raise HTTPException(401, "invalid or expired session")
    wallet = claims["sub"]
    status = c.chain.identity_status(claims["did"])
    if status != 1:  # ACTIVE
        raise HTTPException(403, f"identity not active (status={status})")
    return claims


# ── schemas ─────────────────────────────────────────────────────────

class NonceReq(BaseModel):
    address: str = Field(min_length=42, max_length=42)


class VerifyReq(BaseModel):
    message: str
    signature: str


class RegisterIdentityReq(BaseModel):
    anchor: str
    sbu_id: int
    recovery_keys: list[str] = Field(min_length=2)
    custodian: Optional[str] = ""
    display_name: str = ""
    clearance: int = 1
    is_canary: bool = False


class AddWalletReq(BaseModel):
    anchor: str
    wallet: str
    tier: int = Field(ge=2, le=4)  # Escalation/Recovery/Custodian


class RotateKeyReq(BaseModel):
    anchor: str
    new_key: str


class RevokeWalletReq(BaseModel):
    anchor: str
    wallet: str


class InitiateRecoveryReq(BaseModel):
    anchor: str
    new_key: str
    deadline: int
    recovery_sigs: list[str]


class ExecuteRecoveryReq(BaseModel):
    anchor: str
    new_key: str
    deadline: int
    nonce_used: int


class AssetCreateReq(BaseModel):
    asset_type: int = Field(ge=0, le=4)
    sensitivity: int = Field(ge=1, le=5)
    sbu: int
    project: int
    mime: str = "application/octet-stream"
    display_name: str = ""


class TransferIntentReq(BaseModel):
    asset_id: int
    to: str
    nonce: int
    deadline: int


class ExecuteTransferReq(BaseModel):
    asset_id: int
    to: str
    nonce: int
    deadline: int
    holder_sig: str   # hex
    custodian_sig: str
    schedule_only: bool = False


class AccessCheckReq(BaseModel):
    action: str
    op_class: str  # READ/WRITE/CONFIG/CRITICAL_STATE
    resource_id: str
    resource_sbu: int
    resource_project: int
    resource_sensitivity: int
    required_roles: list[str] = []


class RiskQueryReq(BaseModel):
    hour_z: float = 0.0
    device_novelty: float = 0.0
    sens_delta: float = 0.0
    cross_sbu_flag: float = 0.0
    failed_auth_24h: float = 0.0
    transfers_24h: float = 0.0
    grants_24h: float = 0.0


class WebAuthnRegisterOptionsReq(BaseModel):
    user_id: str


class WebAuthnRegisterVerifyReq(BaseModel):
    challenge: str
    credential_id: str
    client_data_json: str
    auth_data: str
    public_key_pem: str


class WebAuthnLoginOptionsReq(BaseModel):
    user_id: str


class WebAuthnLoginVerifyReq(BaseModel):
    credential_id: str
    challenge: str
    client_data_json: str
    auth_data: str
    signature: str


class HardwareAttestationReq(BaseModel):
    key_id: str
    pin: str = "123456"


class PipelineIngestReq(BaseModel):
    actor_did: str
    action: str
    sensitivity: int = 1
    features: list[float]
    flagged_as_anomaly: bool = False
    audit_hash: str = ""


# ── routers ─────────────────────────────────────────────────────────

auth_router = APIRouter(prefix="/auth", tags=["auth"])


@auth_router.post("/bootstrap-admin")
async def bootstrap_admin(request: Request, c: Container = Depends(db)):
    """One-time first-admin bootstrap for a fresh deployment.

    Guarded by KAVACH_BOOTSTRAP_TOKEN env (must be set; single-use).
    After bootstrap, all identity creation flows through authenticated
    /v1/identity/register (registrar-gated on-chain).
    """
    import os

    token = os.environ.get("KAVACH_BOOTSTRAP_TOKEN", "")
    if not token:
        raise HTTPException(404, "bootstrap disabled")
    body = await request.json()
    if not _secrets.compare_digest(str(body.get("bootstrap_token", "")), token):
        raise HTTPException(403, "bad bootstrap token")
    if getattr(c, "_bootstrapped", False) or c.identity_store.get("bootstrap_done"):
        raise HTTPException(409, "already bootstrapped")

    anchor = body["anchor"].lower()
    custodian = body.get("custodian", "")
    recovery = body["recovery_keys"]
    c.chain.register_identity(anchor, body.get("sbu_id", 0), recovery, custodian)
    c.chain.activate_identity(anchor)
    c.identity_store.upsert(anchor, display_name="Platform Admin", clearance=5)
    c.identity_store.upsert("bootstrap_done", note="done")
    c.audit.append(actor_did="system", action="bootstrap_admin", decision="ALLOW",
                   resource=anchor)
    return {"anchor": anchor, "status": "ACTIVE"}


@auth_router.post("/nonce")
async def issue_nonce(req: NonceReq, c: Container = Depends(db)):
    nonce, expires = c.nonces.issue(req.address)
    return {"nonce": nonce, "expires_at": expires}


@auth_router.post("/verify")
async def verify_siwe(req: VerifyReq, c: Container = Depends(db)):
    try:
        fields = verify(
            req.message, req.signature,
            expected_domain=c.domain, expected_chain_id=c.chain.chain_id
            if hasattr(c.chain, "chain_id") else 31337,
            nonce_consume_fn=lambda n, a: c.nonces.consume(n, a),
        )
    except VerificationError as e:
        c.audit.append(actor_did=req.message.split("\n")[1][:42] if "\n" in req.message else "?",
                        action="authn", decision="DENY", reason_codes=[e.reason])
        raise HTTPException(401, e.reason)

    anchor = fields.address.lower()
    status = c.chain.identity_status(anchor)
    if status != 1:
        c.features.observe_auth(anchor, success=False)
        c.audit.append(actor_did=anchor, action="authn", decision="DENY",
                       reason_codes=["identity_not_active"])
        raise HTTPException(403, f"identity not active (status={status})")

    # canary: any auth attempt = CRITICAL
    rec = c.identity_store.get(anchor) or {}
    if rec.get("is_canary"):
        c.audit.append(actor_did=anchor, action="authn", decision="BLOCK",
                       reason_codes=["canary_touch_critical"], risk_score=100, band="CRITICAL")
    else:
        c.features.observe_auth(anchor, success=True, device="api")

    token, exp = c.sessions.mint(wallet_address=fields.address, did_anchor=anchor,
                                 chain_id=fields.chain_id)
    c.audit.append(actor_did=anchor, action="authn", decision="ALLOW")
    return {"session_token": token, "did": anchor, "expires_at": exp}


@auth_router.post("/webauthn/register/options")
async def webauthn_register_options(req: WebAuthnRegisterOptionsReq):
    from app.authn.fido2 import fido2_service
    return fido2_service.generate_registration_options(req.user_id)


@auth_router.post("/webauthn/register/verify")
async def webauthn_register_verify(req: WebAuthnRegisterVerifyReq):
    import base64
    from app.authn.fido2 import fido2_service
    try:
        cred = fido2_service.verify_registration(
            challenge_b64=req.challenge,
            credential_id_b64=req.credential_id,
            client_data_json=req.client_data_json.encode("utf-8") if not req.client_data_json.startswith("ey") else base64.b64decode(req.client_data_json),
            auth_data=base64.b64decode(req.auth_data) if len(req.auth_data) > 40 else bytes.fromhex(req.auth_data),
            public_key_pem=req.public_key_pem,
        )
        return {"status": "REGISTERED", "credential_id": cred.credential_id}
    except Exception as e:
        raise HTTPException(400, str(e))


@auth_router.post("/webauthn/login/options")
async def webauthn_login_options(req: WebAuthnLoginOptionsReq):
    from app.authn.fido2 import fido2_service
    return fido2_service.generate_assertion_options(req.user_id)


@auth_router.post("/webauthn/login/verify")
async def webauthn_login_verify(req: WebAuthnLoginVerifyReq, c: Container = Depends(db)):
    import base64
    from app.authn.fido2 import fido2_service
    try:
        client_data_bytes = req.client_data_json.encode("utf-8") if not req.client_data_json.startswith("ey") else base64.b64decode(req.client_data_json)
        auth_data_bytes = base64.b64decode(req.auth_data) if len(req.auth_data) > 40 else bytes.fromhex(req.auth_data)
        sig_bytes = base64.b64decode(req.signature) if not req.signature.startswith("0x") else bytes.fromhex(req.signature[2:])
        fido2_service.verify_assertion(
            credential_id_b64=req.credential_id,
            challenge_b64=req.challenge,
            client_data_json=client_data_bytes,
            auth_data=auth_data_bytes,
            signature=sig_bytes,
        )
        token, exp = c.sessions.mint(req.credential_id, req.credential_id, 31337)
        return {"session_token": token, "expires_at": exp, "auth_type": "FIDO2_HARDWARE"}
    except Exception as e:
        raise HTTPException(401, str(e))


@auth_router.post("/hardware/attestation")
async def hardware_attestation(req: HardwareAttestationReq):
    from app.chain.pkcs11 import pkcs11_engine
    try:
        pkcs11_engine.login(slot_id=0, pin=req.pin)
        return pkcs11_engine.verify_attestation(req.key_id)
    except Exception as e:
        raise HTTPException(400, str(e))


identity_router = APIRouter(prefix="/identity", tags=["identity"])


@identity_router.post("/register")
async def register_identity(req: RegisterIdentityReq, c: Container = Depends(db),
                            actor: dict = Depends(current_actor)):
    try:
        c.chain.register_identity(req.anchor, req.sbu_id, req.recovery_keys,
                                  req.custodian or "")
        c.chain.activate_identity(req.anchor)
    except ChainError as e:
        raise HTTPException(400, e.reason)
    c.identity_store.upsert(req.anchor, display_name=req.display_name,
                            clearance=req.clearance, is_canary=req.is_canary)
    c.audit.append(actor_did=actor["did"], action="identity_register", decision="ALLOW",
                   resource=req.anchor)
    return {"anchor": req.anchor, "status": "ACTIVE"}


@identity_router.post("/suspend")
async def suspend_identity(anchor: str, c: Container = Depends(db),
                           actor: dict = Depends(current_actor)):
    try:
        c.chain.suspend_identity(anchor)
    except ChainError as e:
        raise HTTPException(400, e.reason)
    c.audit.append(actor_did=actor["did"], action="identity_suspend", decision="ALLOW",
                   resource=anchor)
    return {"anchor": anchor, "status": "SUSPENDED"}


@identity_router.post("/wallet")
async def add_wallet(req: AddWalletReq, c: Container = Depends(db),
                     actor: dict = Depends(current_actor)):
    try:
        c.chain.add_wallet(req.anchor, req.wallet, req.tier)
    except ChainError as e:
        raise HTTPException(400, e.reason)
    c.audit.append(actor_did=actor["did"], action="wallet_add", decision="ALLOW",
                   resource=req.anchor)
    return {"ok": True}


@identity_router.post("/wallet/revoke")
async def revoke_wallet(req: RevokeWalletReq, c: Container = Depends(db),
                        actor: dict = Depends(current_actor)):
    try:
        c.chain.revoke_wallet(req.anchor, req.wallet)
    except ChainError as e:
        raise HTTPException(400, e.reason)
    c.audit.append(actor_did=actor["did"], action="wallet_revoke", decision="ALLOW",
                   resource=req.wallet)
    return {"ok": True}


@identity_router.post("/rotate-key")
async def rotate_key(req: RotateKeyReq, c: Container = Depends(db),
                     actor: dict = Depends(current_actor)):
    try:
        c.chain.rotate_operational_key(req.anchor, req.new_key)
    except ChainError as e:
        raise HTTPException(400, e.reason)
    c.audit.append(actor_did=actor["did"], action="key_rotate", decision="ALLOW",
                   resource=req.anchor)
    return {"anchor": req.anchor, "new_key": req.new_key, "status": "ROTATED"}


@identity_router.post("/recovery/initiate")
async def initiate_recovery(req: InitiateRecoveryReq, c: Container = Depends(db),
                            actor: dict = Depends(current_actor)):
    sigs = [bytes.fromhex(s.removeprefix("0x")) for s in req.recovery_sigs]
    try:
        tx_hash, nonce = c.chain.initiate_recovery(req.anchor, req.new_key, req.deadline, sigs)
    except ChainError as e:
        raise HTTPException(400, e.reason)
    c.audit.append(actor_did=actor["did"], action="recovery_initiate", decision="ALLOW",
                   resource=req.anchor, risk_score=50, band="MEDIUM")
    return {"tx_hash": "0x" + tx_hash.hex(), "nonce": nonce, "status": "RECOVERY_INITIATED"}


@identity_router.post("/recovery/execute")
async def execute_recovery(req: ExecuteRecoveryReq, c: Container = Depends(db),
                           actor: dict = Depends(current_actor)):
    try:
        c.chain.execute_recovery(req.anchor, req.new_key, req.deadline, req.nonce_used)
    except ChainError as e:
        raise HTTPException(400, e.reason)
    c.audit.append(actor_did=actor["did"], action="recovery_execute", decision="ALLOW",
                   resource=req.anchor, risk_score=10, band="LOW")
    return {"anchor": req.anchor, "new_controller": req.new_key, "status": "RECOVERED"}


@identity_router.get("/{anchor}")
async def get_identity(anchor: str, c: Container = Depends(db),
                       actor: dict = Depends(current_actor)):
    rec = c.identity_store.get(anchor) or {}
    status = c.chain.identity_status(anchor)
    return {
        "anchor": anchor, "status": status,
        "display_name": rec.get("display_name", ""),
        "roles": rec.get("roles", []),
        "clearance": rec.get("clearance", 1),
        "custodian": c.chain.custodian_of(anchor) if status >= 0 else "",
    }


assets_router = APIRouter(prefix="/assets", tags=["assets"])


@assets_router.post("")
async def create_asset(
    asset_type: int, sensitivity: int, sbu: int, project: int,
    mime: str = "application/octet-stream", display_name: str = "",
    request: Request = None, c: Container = Depends(db),
    actor: dict = Depends(current_actor),
):
    from app.assets.service import AssetMeta

    body = await request.body()
    if not body:
        raise HTTPException(400, "content required (raw body)")
    meta = AssetMeta(
        asset_id=int(time.time() * 1000) % (10**9),  # demo id; prod: uuid sequence
        asset_type=asset_type, sensitivity=sensitivity, sbu=sbu,
        project=project, owner=actor["did"], mime=mime,
        display_name=display_name,
    )
    # KAP gate: asset registration is a WRITE
    ident = c.identity_store.identity_view(actor["did"])
    resource = Resource(resource_id=str(meta.asset_id), sbu=sbu, project=project,
                        sensitivity=sensitivity)
    decision = c.kap.decide(ident, "asset_register", OpClass.WRITE, resource,
                            Context(now=time.time(), session_valid=True))
    c.features.observe_action(actor["did"], "asset_register", sensitivity)
    if decision.decision in (Decision.BLOCK, Decision.QUARANTINE):
        c.audit.append(actor_did=actor["did"], action="asset_register", decision="BLOCK",
                       resource=str(meta.asset_id), reason_codes=decision.reason_codes,
                       risk_score=decision.risk_score, band=decision.band.value if decision.band else None)
        raise HTTPException(403, {"decision": decision.decision.value, "reasons": decision.reason_codes})

    out = c.assets.register_asset(meta, body, actor=actor["did"])
    return out


@assets_router.post("/{asset_id}/tamper")
async def tamper_asset(asset_id: int, c: Container = Depends(db),
                       actor: dict = Depends(current_actor)):
    """DEMO ONLY (KAVACH_DEMO_MODE): flip one byte in stored ciphertext to show
    QIL detection + auto-lock. Never enabled in production."""
    import os

    if os.environ.get("KAVACH_DEMO_MODE", "1") != "1":
        raise HTTPException(404, "demo mode disabled")
    rec = c.assets._assets.get(asset_id)
    if not rec:
        raise HTTPException(404, "not found")
    blob = bytearray(c.blobs.get(rec["ct_ref"]))
    blob[min(200, len(blob) - 1)] = (blob[min(200, len(blob) - 1)] + 13) % 256
    c.blobs.put(rec["ct_ref"], bytes(blob))
    c.audit.append(actor_did=actor["did"], action="tamper_simulation", decision="ALLOW",
                   resource=str(asset_id), risk_score=100, band="CRITICAL")
    return {"detail": f"Byte flipped in storage for asset {asset_id}; re-run verify."}


@assets_router.get("/{asset_id}/verify")
async def verify_asset(asset_id: int, c: Container = Depends(db),
                       actor: dict = Depends(current_actor)):
    v = c.assets.verify(asset_id)
    if "error" in v:
        raise HTTPException(404, v["error"])
    c.audit.append(actor_did=actor["did"], action="asset_verify", decision="ALLOW",
                   resource=str(asset_id),
                   risk_score=0 if v["integrity_ok"] else 100)
    return v


@assets_router.get("/{asset_id}/content")
async def read_asset(asset_id: int, c: Container = Depends(db),
                     actor: dict = Depends(current_actor)):
    # KAP: READ decision with risk engine
    ident = c.identity_store.identity_view(actor["did"])
    meta = c.assets.meta_of(asset_id)
    if not meta:
        raise HTTPException(404, "not found")
    resource = Resource(resource_id=str(asset_id), sbu=meta.sbu, project=meta.project,
                        sensitivity=meta.sensitivity)
    decision = c.kap.decide(ident, "asset_read", OpClass.READ, resource,
                            Context(now=time.time(), session_valid=True))
    c.features.observe_action(actor["did"], "asset_read", meta.sensitivity)
    if decision.decision == Decision.BLOCK:
        raise HTTPException(403, {"decision": "BLOCK", "reasons": decision.reason_codes})
    if decision.decision == Decision.STEP_UP:
        raise HTTPException(428, {"decision": "STEP_UP", "risk": decision.risk_score,
                                  "features": decision.top_features})
    out = c.assets.read(asset_id, actor=actor["did"])
    if out is None:
        raise HTTPException(409, "integrity failure — asset locked")
    _meta, plaintext = out
    from fastapi.responses import Response
    return Response(content=plaintext, media_type=_meta.mime)


@assets_router.get("/{asset_id}/history")
async def asset_history(asset_id: int, c: Container = Depends(db),
                        actor: dict = Depends(current_actor)):
    events = [e for e in c.audit.events() if e.resource == str(asset_id)]
    return {"asset_id": asset_id,
            "events": [{"seq": e.seq, "ts": e.ts, "action": e.action,
                        "decision": e.decision} for e in events]}


@assets_router.post("/{asset_id}/mint")
async def mint(asset_id: int, soulbound: bool = False,
               c: Container = Depends(db), actor: dict = Depends(current_actor)):
    meta = c.assets.meta_of(asset_id)
    if not meta:
        raise HTTPException(404, "not found")
    ident = c.identity_store.identity_view(actor["did"])
    resource = Resource(resource_id=str(asset_id), sbu=meta.sbu, project=meta.project,
                        sensitivity=meta.sensitivity)
    decision = c.kap.decide(ident, "asset_mint", OpClass.CRITICAL_STATE, resource,
                            Context(now=time.time(), session_valid=True))
    if decision.decision == Decision.BLOCK:
        raise HTTPException(403, decision.reason_codes)
    try:
        c.chain.mint_nft(asset_id, meta.owner, soulbound)
    except ChainError as e:
        raise HTTPException(400, e.reason)
    c.audit.append(actor_did=actor["did"], action="asset_mint", decision="ALLOW",
                   resource=str(asset_id))
    return {"asset_id": asset_id, "soulbound": soulbound,
            "owner": c.chain.nft_owner(asset_id)}


@assets_router.post("/{asset_id}/transfer")
async def transfer(asset_id: int, req: ExecuteTransferReq,
                   c: Container = Depends(db), actor: dict = Depends(current_actor)):
    meta = c.assets.meta_of(asset_id)
    if not meta:
        raise HTTPException(404, "not found")
    ident = c.identity_store.identity_view(actor["did"])
    resource = Resource(resource_id=str(asset_id), sbu=meta.sbu, project=meta.project,
                        sensitivity=meta.sensitivity)
    decision = c.kap.decide(ident, "asset_transfer", OpClass.CRITICAL_STATE, resource,
                            Context(now=time.time(), session_valid=True))
    if decision.decision == Decision.BLOCK:
        raise HTTPException(403, decision.reason_codes)

    holder_sig = bytes.fromhex(req.holder_sig.removeprefix("0x"))
    cust_sig = bytes.fromhex(req.custodian_sig.removeprefix("0x"))
    try:
        if req.schedule_only:
            c.chain.schedule_s4(asset_id, actor["did"], req.to, req.nonce, req.deadline,
                                holder_sig, cust_sig)
            return {"status": "scheduled", "executes_after": req.deadline - 86400}
        c.chain.execute_dual_control(asset_id, actor["did"], req.to, req.nonce,
                                     req.deadline, holder_sig, cust_sig)
    except ChainError as e:
        c.audit.append(actor_did=actor["did"], action="asset_transfer", decision="DENY",
                       resource=str(asset_id), reason_codes=[f"chain:{e.reason}"])
        raise HTTPException(400, e.reason)
    c.audit.append(actor_did=actor["did"], action="asset_transfer", decision="ALLOW",
                   resource=str(asset_id))
    return {"status": "transferred", "owner": c.chain.nft_owner(asset_id)}


@assets_router.get("/{asset_id}/intent-data")
async def intent_data(asset_id: int, to: str, nonce: int, deadline: int,
                      c: Container = Depends(db),
                      actor: dict = Depends(current_actor)):
    """Serve EIP-712 payload for wallet-side signing."""
    signable = intent_signable(asset_id, actor["did"], to, nonce, deadline,
                               c.chain.chain_id if hasattr(c.chain, "chain_id") else 31337,
                               c.chain.nft_verifying)
    return {
        "domain": {"name": "KAVACH-AssetNFT", "version": "1",
                   "chainId": c.chain.chain_id if hasattr(c.chain, "chain_id") else 31337,
                   "verifyingContract": c.chain.nft_verifying},
        "types": {"TransferIntent": [
            {"name": "assetId", "type": "uint256"},
            {"name": "from", "type": "address"},
            {"name": "to", "type": "address"},
            {"name": "nonce", "type": "uint256"},
            {"name": "deadline", "type": "uint256"},
        ]},
        "message": {"assetId": asset_id, "from": actor["did"], "to": to,
                    "nonce": nonce, "deadline": deadline},
    }


access_router = APIRouter(prefix="/access", tags=["access"])


@access_router.post("/check")
async def access_check(req: AccessCheckReq, c: Container = Depends(db),
                       actor: dict = Depends(current_actor)):
    ident = c.identity_store.identity_view(actor["did"])
    resource = Resource(resource_id=req.resource_id, sbu=req.resource_sbu,
                        project=req.resource_project,
                        sensitivity=req.resource_sensitivity,
                        required_roles=req.required_roles)
    decision = c.kap.decide(ident, req.action, OpClass(req.op_class), resource,
                            Context(now=time.time(), session_valid=True))
    return {
        "decision": decision.decision.value,
        "band": decision.band.value if decision.band else None,
        "risk_score": decision.risk_score,
        "top_features": decision.top_features,
        "requires_mfa": decision.requires_mfa,
        "requires_dual_control": decision.requires_dual_control,
        "reason_codes": decision.reason_codes,
    }


audit_router = APIRouter(prefix="/audit", tags=["audit"])


@audit_router.get("/events")
async def audit_events(action: str = "", limit: int = 50,
                       c: Container = Depends(db),
                       actor: dict = Depends(current_actor)):
    evs = c.audit.events()
    if action:
        evs = [e for e in evs if e.action == action]
    return {"events": [{"seq": e.seq, "ts": e.ts, "actor": e.actor_did,
                        "action": e.action, "decision": e.decision,
                        "reasons": e.reason_codes, "risk": e.risk_score}
                       for e in evs[-limit:]]}


@audit_router.post("/seal")
async def seal_audit(c: Container = Depends(db), actor: dict = Depends(current_actor)):
    rec = c.seal_audit()
    if rec is None:
        return {"status": "nothing to seal"}
    return {"seal_index": rec.index, "merkle_root": rec.merkle_root,
            "event_count": rec.event_count}


@audit_router.get("/events/{seq}/proof")
async def event_proof(seq: int, c: Container = Depends(db),
                      actor: dict = Depends(current_actor)):
    pb = c.audit.membership_proof(seq)
    if pb is None:
        raise HTTPException(404, "not sealed or not found")
    return pb


risk_router = APIRouter(prefix="/risk", tags=["risk"])


@risk_router.post("/score")
async def risk_score(req: RiskQueryReq, c: Container = Depends(db),
                     actor: dict = Depends(current_actor)):
    from app.risk.netra import BehaviorFeatures

    f = BehaviorFeatures(**req.model_dump())
    out = c.netra.score(f)
    return {"score": out.score, "top_features": out.top_features,
            "components": out.components, "model_version": out.model_version}


# ── DRISHTI — read-only AI audit copilot ─────────────────────────────

ai_router = APIRouter(prefix="/ai", tags=["ai"])

# simple per-actor sliding-window rate limit (LLM10: resource consumption)
_AI_RATE = {}  # did -> list[timestamps]


class AiQueryReq(BaseModel):
    question: str = Field(min_length=3, max_length=500)


@ai_router.post("/query")
async def ai_query(req: AiQueryReq, c: Container = Depends(db),
                   actor: dict = Depends(current_actor)):
    from app.ai.drishti import ActorScope

    # scope from session claims + off-chain attrs (row-level, pre-retrieval)
    rec = c.identity_store.get(actor["did"]) or {}
    roles = [r["role"] for r in rec.get("roles", [])]
    scope = ActorScope(
        did=actor["did"],
        display_name=rec.get("display_name", ""),
        clearance=rec.get("clearance", 1),
        roles=roles,
    )

    # rate limit: 12 queries / 5 min / actor
    now = time.time()
    win = _AI_RATE.setdefault(actor["did"], [])
    win[:] = [t for t in win if now - t < 300]
    if len(win) >= 12:
        raise HTTPException(429, "rate limit: 12 queries / 5 minutes")
    win.append(now)

    try:
        result = c.drishti.query(scope, req.question)
    except Exception:
        c.audit.append(actor_did=actor["did"], action="ai_query",
                       decision="ERROR", reason_codes=["internal_error"])
        raise HTTPException(500, "copilot internal error")

    # log every copilot interaction to the H4 chain (tamper-evident)
    c.audit.append(
        actor_did=actor["did"], action="ai_query",
        decision=result.refusal.upper() if result.refusal else "ANSWERED",
        reason_codes=[result.intent],
        risk_score=0 if result.refusal else min(5, len(result.citations)),
    )

    return result.dict()


# Streaming continuous training pipeline
_pipeline = None


def get_pipeline(c: Container):
    global _pipeline
    if _pipeline is None:
        from app.risk.pipeline import ProductionModelTrainingPipeline
        _pipeline = ProductionModelTrainingPipeline(netra_engine=c.netra)
    return _pipeline


@ai_router.get("/pipeline/status")
async def pipeline_status(c: Container = Depends(db)):
    p = get_pipeline(c)
    return p.get_status()


@ai_router.post("/pipeline/ingest")
async def pipeline_ingest(req: PipelineIngestReq, c: Container = Depends(db)):
    from app.risk.streaming import TelemetryEvent
    p = get_pipeline(c)
    ev = TelemetryEvent(
        actor_did=req.actor_did,
        action=req.action,
        sensitivity=req.sensitivity,
        features=req.features,
        flagged_as_anomaly=req.flagged_as_anomaly,
        audit_hash=req.audit_hash,
    )
    return p.ingest_telemetry_event(ev)


@ai_router.post("/pipeline/retrain")
async def pipeline_retrain(c: Container = Depends(db)):
    p = get_pipeline(c)
    meta = p.retrain_and_hotswap(reason="manual_api_trigger")
    if meta is None:
        raise HTTPException(400, "Insufficient training samples (minimum 50 required) or scikit-learn unavailable")
    return {"status": "HOTSWAPPED", "new_version": meta.version, "sample_count": meta.sample_count}


public_router = APIRouter(prefix="/p", tags=["public"])


@public_router.get("/verify/{asset_id}")
async def public_verify(asset_id: int, c: Container = Depends(db)):
    """No auth. Provenance + integrity verdict only — zero PII."""
    meta = c.assets.meta_of(asset_id)
    if not meta:
        raise HTTPException(404, "asset not found")
    v = c.assets.verify(asset_id)
    owner = c.chain.nft_owner(asset_id)
    return {
        "asset_id": asset_id,
        "asset_type": meta.asset_type,
        "sensitivity": meta.sensitivity,
        "status": "verifiable",
        "owner_wallet": (owner[:8] + "…" + owner[-6:]) if owner else None,
        "integrity": v.get("layers", v),
        "verdict": "PASS" if v.get("integrity_ok") else "FAIL",
    }


@public_router.get("/health")
async def health(c: Container = Depends(db)):
    return {"status": "ok", "chain_mode": c.chain.mode,
            "audit_events": len(c.audit.events()), "seals": len(c.audit.seals())}


@public_router.post("/demo/init")
async def demo_init(c: Container = Depends(db)):
    """One-click demo scenario bootstrap (dev/demo only).

    Creates: platform admin, custodian, engineer + escalation wallet, a canary
    identity, one S4 doc and one S3 equipment asset (encrypted, QIL-anchored).
    Returns the demo private keys — DEMO ONLY, never in production (guarded by
    KAVACH_DEMO_MODE env).
    """
    import os

    if os.environ.get("KAVACH_DEMO_MODE", "1") != "1":
        raise HTTPException(404, "demo mode disabled")

    if c.identity_store.get("demo_done"):
        dp = c.identity_store.get("demo_personas")
        p_dict = dp.get("personas", dp) if isinstance(dp, dict) else dp
        return {"status": "already_initialized",
                "personas": p_dict,
                "assets": [{"id": 1001, "name": "Radar-X Design Doc v4", "sensitivity": 4},
                           {"id": 1002, "name": "TIU SN-2291 (minted)", "sensitivity": 3}]}

    from eth_account import Account

    admin, custodian, engineer, escalation, canary = (Account.create() for _ in range(5))
    rec_admin = [Account.create().address for _ in range(3)]
    rec_eng = [Account.create().address for _ in range(3)]
    rec_canary = [Account.create().address for _ in range(3)]

    # identities
    c.chain.register_identity(admin.address, 0, rec_admin, custodian.address)
    c.chain.activate_identity(admin.address)
    c.identity_store.upsert(admin.address, display_name="Platform Admin (Priya)", clearance=5)

    c.chain.register_identity(engineer.address, 1, rec_eng, custodian.address)
    c.chain.activate_identity(engineer.address)
    c.chain.add_wallet(engineer.address, escalation.address, TIER_ESCALATION)
    c.identity_store.upsert(engineer.address, display_name="Engineer Sneha (SBU 1)", clearance=4)
    c.identity_store.grant_role(engineer.address, "engineer", 1, 10)

    c.chain.register_identity(canary.address, 9, rec_canary, "")
    c.chain.activate_identity(canary.address)
    c.identity_store.upsert(canary.address, display_name="", is_canary=True)

    # assets: register via asset service so QIL ladder + encryption are real
    from app.assets.service import AssetMeta

    doc_meta = AssetMeta(asset_id=1001, asset_type=0, sensitivity=4, sbu=1, project=10,
                         owner=engineer.address.lower(), mime="application/octet-stream",
                         display_name="Radar-X Design Doc v4")
    c.assets.register_asset(doc_meta, b"RADAR-X FINAL DESIGN REV 4 - ANTENNA ARRAY LAYOUT - CONFIDENTIAL " * 20,
                            actor=engineer.address.lower())
    equip_meta = AssetMeta(asset_id=1002, asset_type=2, sensitivity=3, sbu=1, project=10,
                           owner=engineer.address.lower(), mime="text/plain",
                           display_name="Thermal Imaging Unit SN-2291")
    c.assets.register_asset(equip_meta, b"S3 THERMAL IMAGING UNIT SN-2291 MAINTENANCE CERT " * 10,
                            actor=engineer.address.lower())
    c.chain.mint_nft(1002, engineer.address.lower(), soulbound=False)

    personas = {
        "admin": {"address": admin.address, "private_key": admin.key.hex(),
                  "name": "Platform Admin (Priya)", "sbu": 0},
        "custodian": {"address": custodian.address, "private_key": custodian.key.hex(),
                      "name": "Custodian (Institutional)", "sbu": 0},
        "engineer": {"address": engineer.address, "private_key": engineer.key.hex(),
                     "name": "Engineer Sneha (SBU 1)", "sbu": 1},
        "escalation": {"address": escalation.address, "private_key": escalation.key.hex(),
                       "name": "Sneha's Escalation Wallet", "sbu": 1},
        "canary": {"address": canary.address, "private_key": canary.key.hex(),
                   "name": "CANARY (bait identity)", "sbu": 9},
    }
    c.identity_store.upsert("demo_done", note="done")
    c.identity_store.upsert("demo_personas", personas=personas)

    c.audit.append(actor_did="system", action="demo_init", decision="ALLOW")
    return {"status": "initialized", "personas": personas,
            "assets": [{"id": 1001, "name": "Radar-X Design Doc v4", "sensitivity": 4},
                       {"id": 1002, "name": "TIU SN-2291 (minted)", "sensitivity": 3}]}
