"""QIL — Quad-Hash Integrity Ladder (H1–H4).

H1 = SHA-256(ciphertext)                     content commitment (keyless verification)
H2 = SHA-256(canonical manifest JSON)        storage-layer commitment
H3 = keccak256(H1 ‖ H2 ‖ metaHash)           on-chain anchor
H4 = hash-chained audit events + batch Merkle seals
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

BLOCK_SIZE = 4 * 1024 * 1024  # 4 MiB
ALGO_VER = "QIL-1"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def keccak256(data: bytes) -> bytes:
    try:
        from Crypto.Hash import keccak  # pycryptodome

        k = keccak.new(digest_bits=256)
        k.update(data)
        return k.digest()
    except ImportError:
        # fallback: eth-hash with pysha3-style; web3 installs this
        from eth_hash.auto import keccak as _keccak

        return _keccak(data)


# ── H1 ─────────────────────────────────────────────────────────────

def h1_of(ciphertext: bytes) -> str:
    """Content commitment — computed over encrypted bytes only."""
    return sha256_hex(ciphertext)


# ── H2 ─────────────────────────────────────────────────────────────

@dataclass
class StorageManifest:
    asset_id: str
    version_id: str
    algo_ver: str = ALGO_VER
    block_size: int = BLOCK_SIZE
    blocks: list[dict[str, Any]] = field(default_factory=list)
    total_size: int = 0
    mime: str = ""
    created_at: str = ""

    def canonical(self) -> str:
        return json.dumps(self.__dict__, sort_keys=True, separators=(",", ":"))


def build_manifest(asset_id: str, version_id: str, ciphertext: bytes, mime: str, created_at: str) -> tuple[StorageManifest, str]:
    """Split ciphertext into blocks, hash each, return manifest + H2."""
    m = StorageManifest(asset_id=asset_id, version_id=version_id, mime=mime, created_at=created_at)
    for idx in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[idx : idx + BLOCK_SIZE]
        m.blocks.append({"index": idx // BLOCK_SIZE, "size": len(block), "h": sha256_hex(block)})
    m.total_size = len(ciphertext)
    return m, sha256_hex(m.canonical().encode())


# ── H3 ─────────────────────────────────────────────────────────────

def canonical_meta(meta: dict[str, Any]) -> str:
    return json.dumps(meta, sort_keys=True, separators=(",", ":"))


def meta_hash_of(meta: dict[str, Any], prev_version_h3: str | None = None) -> bytes:
    """m = keccak256(canon(meta ∪ {prevVersionH3})) — binds metadata and the previous version."""
    meta_with_prev = dict(meta)
    meta_with_prev["prevVersionH3"] = prev_version_h3
    return keccak256(canonical_meta(meta_with_prev).encode())


def h3_of(h1_hex: str, h2_hex: str, meta: dict[str, Any], prev_version_h3: str | None = None) -> str:
    """On-chain anchor: keccak256(H1 ‖ H2 ‖ m)."""
    m = meta_hash_of(meta, prev_version_h3)
    return "0x" + keccak256(bytes.fromhex(h1_hex) + bytes.fromhex(h2_hex) + m).hex()


# ── H4 ─────────────────────────────────────────────────────────────

def audit_event_hash(event: dict[str, Any], prev_hash: str | None, version_byte: str = ALGO_VER) -> str:
    payload = {k: v for k, v in event.items() if k not in ("hash", "prevHash")}
    payload["v"] = version_byte
    if prev_hash:
        payload["prev"] = prev_hash
    return sha256_hex(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())


def merkle_root(leaves: list[str]) -> str:
    """Binary Merkle root over hex leaves — SORTED-pair convention (matches AuditAnchor contract)."""
    if not leaves:
        raise ValueError("no leaves")
    level = [bytes.fromhex(l.removeprefix("0x")) for l in leaves]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])  # duplicate last
        level = [
            keccak256(level[i] + level[i + 1]) if level[i] < level[i + 1]
            else keccak256(level[i + 1] + level[i])
            for i in range(0, len(level), 2)
        ]
    return "0x" + level[0].hex()


def merkle_proof(leaves: list[str], index: int) -> list[str]:
    """Sibling path for leaf at index — SORTED-pair convention (matches contract _verify)."""
    level = [bytes.fromhex(l.removeprefix("0x")) for l in leaves]
    path: list[str] = []
    idx = index
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        sibling_idx = idx ^ 1
        path.append("0x" + level[sibling_idx].hex())
        level = [
            keccak256(level[i] + level[i + 1]) if level[i] < level[i + 1]
            else keccak256(level[i + 1] + level[i])
            for i in range(0, len(level), 2)
        ]
        idx //= 2
    return path


def verify_merkle_proof(leaf: str, proof: list[str], root: str) -> bool:
    """Verify a sorted-pair binary Merkle proof against a root (matches AuditAnchor contract)."""
    current = bytes.fromhex(leaf.removeprefix("0x"))
    for sibling_hex in proof:
        sibling = bytes.fromhex(sibling_hex.removeprefix("0x"))
        if current < sibling:
            current = keccak256(current + sibling)
        else:
            current = keccak256(sibling + current)
    return ("0x" + current.hex().lower()) == root.lower()


# ── verification ───────────────────────────────────────────────────

@dataclass
class QilVerdict:
    h1_pass: bool
    h2_pass: bool
    h3_pass: bool
    h4_pass: bool
    detail: dict[str, Any] = field(default_factory=dict)

    @property
    def integrity_ok(self) -> bool:
        return self.h1_pass and self.h2_pass and self.h3_pass


def verify_ladder(
    ciphertext: bytes,
    manifest: StorageManifest,
    stored_h2_hex: str,
    onchain_h3_hex: str,
    meta: dict[str, Any],
    prev_version_h3: str | None = None,
    expected_h1_hex: str | None = None,
) -> QilVerdict:
    h1 = h1_of(ciphertext)
    h1_pass = True if expected_h1_hex is None else (h1 == expected_h1_hex)
    recomputed_m, recomputed_h2 = build_manifest(
        manifest.asset_id, manifest.version_id, ciphertext, manifest.mime, manifest.created_at
    )
    # Check block-level hashes against manifest blocks
    block_pass = True
    if len(manifest.blocks) == len(recomputed_m.blocks):
        for b1, b2 in zip(manifest.blocks, recomputed_m.blocks):
            if b1.get("h") != b2.get("h"):
                block_pass = False
                break
    else:
        block_pass = False

    h2_pass = (recomputed_h2 == stored_h2_hex) and block_pass
    recomputed_h3 = h3_of(h1, stored_h2_hex, meta, prev_version_h3)
    h3_pass = (recomputed_h3.lower() == onchain_h3_hex.lower())
    
    reason = "OK"
    if not h1_pass:
        reason = "L1_content_hash_mismatch"
    elif not block_pass:
        reason = "L2_block_hash_mismatch"
    elif not h2_pass:
        reason = "L2_manifest_hash_mismatch"
    elif not h3_pass:
        reason = "L3_anchor_hash_mismatch"

    return QilVerdict(
        h1_pass=h1_pass,
        h2_pass=h2_pass,
        h3_pass=h3_pass,
        h4_pass=True,
        detail={
            "h1": h1, "expected_h1": expected_h1_hex,
            "h2_recomputed": recomputed_h2, "h2_expected": stored_h2_hex,
            "h3_recomputed": recomputed_h3, "h3_expected": onchain_h3_hex,
            "reason": reason,
        },
    )
