"""Service container — one object wiring every component (testable, swappable)."""
from __future__ import annotations

import os

from app.assets.service import AssetService
from app.audit.chain import AuditChain
from app.ai.drishti import Drishti
from app.authn.nonce import NonceStore
from app.authn.session import SessionManager, new_session_seed
from app.chain.backend import ChainBackend, LocalChainBackend
from app.policy.kap import KAPEngine
from app.risk.adapter import AuditFeatureExtractor, kap_with_netra
from app.risk.netra import NetraEngine
from app.storage.blobstore import BlobStore, InMemoryBlobStore


class MemIdentityStore:
    """Off-chain identity attributes — PII lives ONLY here, never on-chain."""

    def __init__(self, chain=None):
        self.chain = chain
        self._people: dict[str, dict] = {}

    def bind(self, chain) -> None:
        self.chain = chain

    def upsert(self, anchor: str, **attrs) -> None:
        rec = self._people.setdefault(anchor.lower(), {"roles": [], "clearance": 1,
                                                       "is_canary": False,
                                                       "contractor_expiry": None})
        rec.update(attrs)

    def get(self, anchor: str) -> dict | None:
        return self._people.get(anchor.lower())

    def grant_role(self, anchor: str, role: str, sbu: int, project: int | None = None,
                   expiry: float | None = None) -> None:
        rec = self._people.setdefault(anchor.lower(), {"roles": [], "clearance": 1,
                                                       "is_canary": False,
                                                       "contractor_expiry": None})
        rec["roles"].append({"role": role, "sbu": sbu, "project": project, "expiresAt": expiry})

    def identity_view(self, anchor: str):
        """Build a policy.KAP Identity from off-chain attrs + on-chain status."""
        from app.policy.kap import Identity

        rec = self.get(anchor) or {}
        status_int = self.chain.identity_status(anchor) if self.chain else 1
        status = {1: "ACTIVE", 0: "PROVISIONED", 2: "SUSPENDED", 3: "REVOKED"}.get(status_int, "UNKNOWN")
        return Identity(
            did=anchor, status=status, roles=rec.get("roles", []),
            is_canary=rec.get("is_canary", False),
            contractor_expiry=rec.get("contractor_expiry"),
            clearance=rec.get("clearance", 1),
        )


class Container:
    def __init__(self, *, chain: ChainBackend | None = None, blobs: BlobStore | None = None,
                 session_seed: str | None = None, master_key: bytes | None = None,
                 domain: str = "localhost:3000", netra: NetraEngine | None = None):
        self.chain = chain or LocalChainBackend()
        self.blobs = blobs or InMemoryBlobStore()
        self.nonces = NonceStore()
        seed = session_seed or os.environ.get("KAVACH_SESSION_SEED") or new_session_seed()
        self.sessions = SessionManager(seed)
        master = master_key or bytes.fromhex(
            os.environ.get("KAVACH_MASTER_KEY", "00" * 32)
        )
        self.audit = AuditChain()
        self.netra = netra or NetraEngine()
        self.features = AuditFeatureExtractor()
        self.kap = kap_with_netra(self.netra, self.features)
        self.assets = AssetService(self.blobs, self.chain, self.audit, master)
        self.domain = domain
        self.identity_store = MemIdentityStore(self.chain)
        self.drishti = Drishti(self)

    def seal_audit(self):
        """Seal the pending audit batch and anchor its Merkle root through the chain backend."""
        return self.audit.seal(self.chain.ensure_seal)


_container: Container | None = None


def get_container() -> Container:
    global _container
    if _container is None:
        _container = Container()
    return _container


def set_container(c: Container) -> None:
    global _container
    _container = c
