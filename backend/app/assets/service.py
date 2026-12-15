"""Asset service — the QIL write/read paths with envelope encryption.

Write: content → AES-256-GCM (per-asset data key) → blob store (ciphertext+manifest)
       → H1/H2/H3 → anchor H3 on-chain.
Read:  KAP decision → fetch ciphertext → recompute H1/H2 → verify vs on-chain H3
       → KMS-unwrap data key → decrypt → stream.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.audit.chain import AuditChain
from app.chain.backend import ChainBackend, ChainError
from app.qil.ladder import (QilVerdict, StorageManifest, build_manifest, h1_of, h3_of,
                            meta_hash_of, verify_ladder)
from app.storage.blobstore import BlobStore


@dataclass
class AssetMeta:
    asset_id: int
    asset_type: int          # 0 doc, 1 cert, 2 equipment, 3 license, 4 IP
    sensitivity: int         # 1..5
    sbu: int
    project: int
    owner: str
    mime: str = "application/octet-stream"
    display_name: str = ""
    soulbound: bool = False


class AssetService:
    def __init__(self, blobs: BlobStore, chain: ChainBackend, audit: AuditChain,
                 master_key: bytes, domain: str = "kavach"):
        self.blobs = blobs
        self.chain = chain
        self.audit = audit
        self.master = master_key  # dev MVP: 32-byte key; production: KMS wrap
        self._domain = domain
        self._assets: dict[int, dict[str, Any]] = {}  # app-side registry mirror

    # ── envelope encryption ──────────────────────────────────
    def _wrap(self, data_key: bytes) -> bytes:
        """Dev-only envelope: AES-GCM wrap of the data key under master key."""
        nonce = secrets.token_bytes(12)
        ct = AESGCM(self.master).encrypt(nonce, data_key, b"kavach-keywrap")
        return nonce + ct

    def _unwrap(self, wrapped: bytes) -> bytes:
        nonce, ct = wrapped[:12], wrapped[12:]
        return AESGCM(self.master).decrypt(nonce, ct, b"kavach-keywrap")

    # ── write path ───────────────────────────────────────────
    def register_asset(self, meta: AssetMeta, content: bytes, prev_version_h3: str | None = None,
                       actor: str = "", mfa_ok: bool = False) -> dict:
        """Full QIL write path. Chain holds the authority; this orchestrates."""
        # 1. encrypt
        data_key = AESGCM.generate_key(256)
        nonce = secrets.token_bytes(12)
        ciphertext = AESGCM(data_key).encrypt(nonce, content, b"kavach-asset")
        blob = nonce + ciphertext  # prepend nonce for the reader

        # 2. storage + manifest
        version = secrets.token_hex(8)
        manifest, h2 = build_manifest(str(meta.asset_id), version, blob, meta.mime,
                                      _iso_now())
        ct_ref = f"assets/{meta.asset_id}/{version}/ciphertext.bin"
        mf_ref = f"assets/{meta.asset_id}/{version}/manifest.json"
        self.blobs.put(ct_ref, blob)
        self.blobs.put(mf_ref, manifest.canonical().encode())

        # 3. hashes
        h1 = h1_of(blob)
        h3 = h3_of(h1, h2, _meta_dict(meta), prev_version_h3)

        # 4. on-chain anchor (contract re-validates owner ACTIVE). The first version creates
        #    the asset record; later versions move the version head (append-only H3 chain).
        m_hex = "0x" + meta_hash_of(_meta_dict(meta), prev_version_h3).hex()
        is_new_version = meta.asset_id in self._assets and prev_version_h3 is not None
        try:
            if is_new_version:
                self.chain.add_asset_version(meta.asset_id, h3, m_hex)
            else:
                self.chain.register_asset(
                    meta.asset_id, h3, m_hex,
                    meta.asset_type, meta.sensitivity, meta.sbu, meta.project, meta.owner,
                )
        except ChainError as e:
            self.audit.append(actor_did=actor, action="asset_register",
                              decision="DENY", resource=str(meta.asset_id),
                              reason_codes=[f"chain:{e.reason}"])
            raise

        history = list(self._assets[meta.asset_id]["history"]) if is_new_version else []
        if is_new_version:
            prev = self._assets[meta.asset_id]
            history.append({k: prev[k] for k in ("h1", "h2", "h3", "ct_ref", "mf_ref", "version")})
        self._assets[meta.asset_id] = {
            "meta": meta.__dict__, "h1": h1, "h2": h2, "h3": h3,
            "ct_ref": ct_ref, "mf_ref": mf_ref, "wrapped_key": self._wrap(data_key),
            "version": version, "prev_version_h3": prev_version_h3, "history": history,
        }
        self.audit.append(actor_did=actor, action="asset_version" if is_new_version else "asset_register",
                          decision="ALLOW", resource=str(meta.asset_id), risk_score=0)
        return {"asset_id": meta.asset_id, "h1": h1, "h2": h2, "h3": h3, "version": version}

    # ── read/verify path ─────────────────────────────────────
    def verify(self, asset_id: int) -> dict:
        rec = self._assets.get(asset_id)
        if not rec:
            return {"error": "not_found"}
        blob = self.blobs.get(rec["ct_ref"])
        manifest_raw = self.blobs.get(rec["mf_ref"])
        manifest = StorageManifest(**json.loads(manifest_raw))
        # the reader verifies against the on-chain version head, never against its own copy
        onchain_h3 = self.chain.asset_head(asset_id) or "0x" + "00" * 32
        verdict = verify_ladder(blob, manifest, rec["h2"], onchain_h3,
                                _meta_dict_from(rec["meta"]), rec["prev_version_h3"],
                                expected_h1_hex=rec["h1"])
        return {
            "asset_id": asset_id,
            "h1_pass": verdict.h1_pass, "h2_pass": verdict.h2_pass, "h3_pass": verdict.h3_pass,
            "integrity_ok": verdict.integrity_ok,
            "reason": verdict.detail.get("reason", "OK"),
            "layers": {
                "L1_content": verdict.h1_pass,
                "L2_storage": verdict.h2_pass,
                "L3_chain_anchor": verdict.h3_pass,
            },
            "detail": verdict.detail,
        }

    def read(self, asset_id: int, actor: str = "") -> tuple[AssetMeta, bytes] | None:
        rec = self._assets.get(asset_id)
        if not rec:
            return None
        blob = self.blobs.get(rec["ct_ref"])
        # integrity gate before decrypt
        v = self.verify(asset_id)
        if not v.get("integrity_ok"):
            self.audit.append(actor_did=actor, action="asset_read", decision="DENY",
                              resource=str(asset_id), reason_codes=["integrity_fail"])
            self._lock_on_tamper(asset_id, actor)
            return None
        data_key = self._unwrap(rec["wrapped_key"])
        nonce, ct = blob[:12], blob[12:]
        plaintext = AESGCM(data_key).decrypt(nonce, ct, b"kavach-asset")
        self.audit.append(actor_did=actor, action="asset_read", decision="ALLOW",
                          resource=str(asset_id))
        return AssetMeta(**rec["meta"]), plaintext

    def _lock_on_tamper(self, asset_id: int, actor: str) -> None:
        try:
            self.chain.lock_asset(asset_id)
        except ChainError:
            pass

    # ── queries ──────────────────────────────────────────────
    def meta_of(self, asset_id: int) -> AssetMeta | None:
        rec = self._assets.get(asset_id)
        return AssetMeta(**rec["meta"]) if rec else None

    def add_version(self, asset_id: int, content: bytes, actor: str = "") -> dict:
        rec = self._assets.get(asset_id)
        if not rec:
            raise ChainError("not_found")
        meta = AssetMeta(**rec["meta"])
        out = self.register_asset(meta, content, prev_version_h3=rec["h3"], actor=actor)
        return out


def _meta_dict(meta: AssetMeta) -> dict:
    return {
        "assetId": meta.asset_id, "type": meta.asset_type, "sensitivity": meta.sensitivity,
        "sbu": meta.sbu, "project": meta.project, "owner": meta.owner,
        "displayName": meta.display_name,
    }


def _meta_dict_from(d: dict) -> dict:
    return {
        "assetId": d["asset_id"], "type": d["asset_type"], "sensitivity": d["sensitivity"],
        "sbu": d["sbu"], "project": d["project"], "owner": d["owner"],
        "displayName": d.get("display_name", ""),
    }


def _iso_now() -> str:
    import datetime as _dt
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
