"""Session tokens — short-lived EdDSA (Ed25519) JWTs bound to wallet + chain + device."""
from __future__ import annotations

import time
from datetime import datetime, timezone

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _seed_to_keys(seed_hex: str) -> tuple[bytes, bytes]:
    """Return (private_pem, public_pem) from a 32-byte hex seed."""
    seed = bytes.fromhex(seed_hex.removeprefix("0x"))
    if len(seed) != 32:
        raise ValueError("session_signing_key must be a 32-byte hex seed")
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def new_session_seed() -> str:
    import secrets

    return secrets.token_hex(32)


class SessionManager:
    def __init__(self, seed_hex: str, ttl_seconds: int = 900):
        self.priv_pem, self.pub_pem = _seed_to_keys(seed_hex)
        self.ttl = ttl_seconds

    def mint(self, *, wallet_address: str, did_anchor: str, chain_id: int,
             device_hash: str = "", extra_claims: dict | None = None) -> tuple[str, float]:
        now = time.time()
        exp = now + self.ttl
        claims = {
            "sub": wallet_address.lower(),          # wallet
            "did": did_anchor.lower(),              # identity anchor
            "chain": chain_id,
            "dev": device_hash,
            "iat": int(now),
            "exp": int(exp),
            "jti": f"{int(now * 1000)}-{wallet_address[-8:]}",
        }
        if extra_claims:
            claims.update(extra_claims)
        token = jwt.encode(claims, self.priv_pem, algorithm="EdDSA")
        return token, exp

    def verify(self, token: str) -> dict:
        """Raises jwt.PyJWTError on invalid/expired. Returns claims dict."""
        return jwt.decode(token, self.pub_pem, algorithms=["EdDSA"])

    def is_valid(self, token: str) -> bool:
        try:
            self.verify(token)
            return True
        except jwt.PyJWTError:
            return False


def iso_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
