"""ChainBackend — one protocol, two implementations.

- Web3ChainBackend: delegates ALL authority to the deployed contracts (production/demo).
- LocalChainBackend: in-memory mirror of the SAME rules for tests and frontend dev
  without anvil. It is NOT the security boundary — it exists so the API layer can be
  developed and tested against identical semantics. tests/test_e2e_chain.py runs one
  scenario against both implementations and compares every outcome.

Both enforce: identity lifecycle, wallet tiers, H3 anchoring, locks, soulbound,
dual-control (real EIP-712 signature verification), S4 timelock, replay protection.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Protocol

from eth_account import Account
from eth_account.messages import encode_typed_data

from app.chain.errors import ChainError  # noqa: F401  (re-exported)

STATUS_PROVISIONED, STATUS_ACTIVE, STATUS_SUSPENDED, STATUS_REVOKED = 0, 1, 2, 3
TIER_OPERATIONAL, TIER_ESCALATION, TIER_RECOVERY, TIER_CUSTODIAN = 1, 2, 3, 4

LOCAL_NFT_ADDRESS = "0x00000000000000000000000000000000KAVACH1"  # placeholder replaced below
LOCAL_NFT_ADDRESS = "0x1111111111111111111111111111111111111111"


def intent_signable(asset_id: int, frm: str, to: str, nonce: int, deadline: int,
                    chain_id: int, verifying_contract: str):
    """EIP-712 TransferIntent signable message (client + backend share this)."""
    typed = {
        "domain": {
            "name": "KAVACH-AssetNFT", "version": "1",
            "chainId": chain_id, "verifyingContract": verifying_contract,
        },
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "TransferIntent": [
                {"name": "assetId", "type": "uint256"},
                {"name": "from", "type": "address"},
                {"name": "to", "type": "address"},
                {"name": "nonce", "type": "uint256"},
                {"name": "deadline", "type": "uint256"},
            ],
        },
        "primaryType": "TransferIntent",
        "message": {
            "assetId": asset_id, "from": frm, "to": to,
            "nonce": nonce, "deadline": deadline,
        },
    }
    return encode_typed_data(full_message=typed)


def recovery_signable(did_anchor: str, new_key: str, nonce: int, deadline: int,
                      chain_id: int, verifying_contract: str):
    """EIP-712 Recovery signable message matching DIDRegistry.sol."""
    typed = {
        "domain": {
            "name": "KAVACH-DIDRegistry", "version": "1",
            "chainId": chain_id, "verifyingContract": verifying_contract,
        },
        "types": {
            "EIP712Domain": [
                {"name": "name", "type": "string"},
                {"name": "version", "type": "string"},
                {"name": "chainId", "type": "uint256"},
                {"name": "verifyingContract", "type": "address"},
            ],
            "Recovery": [
                {"name": "didAnchor", "type": "address"},
                {"name": "newKey", "type": "address"},
                {"name": "nonce", "type": "uint256"},
                {"name": "deadline", "type": "uint256"},
            ],
        },
        "primaryType": "Recovery",
        "message": {
            "didAnchor": did_anchor, "newKey": new_key,
            "nonce": nonce, "deadline": deadline,
        },
    }
    return encode_typed_data(full_message=typed)




@dataclass
class LocalIdentity:
    status: int = STATUS_PROVISIONED
    sbu: int = 0
    custodian: str = ""
    wallets: dict[str, int] = field(default_factory=dict)   # wallet → tier
    recovery_keys: list[str] = field(default_factory=list)
    threshold: int = 2
    controller: str = ""
    recovery_nonce: int = 0


@dataclass
class LocalAsset:
    h3: str = ""                    # first version's anchor (immutable, as on-chain)
    head: str = ""                  # current version head
    meta_hash: str = ""
    asset_class: int = 0
    sensitivity: int = 1
    sbu: int = 0
    project: int = 0
    owner: str = ""
    status: str = "active"          # active | locked
    created_at: float = 0.0


class ChainBackend(Protocol):
    mode: str

    # identity
    def register_identity(self, anchor: str, sbu: int, recovery_keys: list[str], custodian: str) -> None: ...
    def activate_identity(self, anchor: str) -> None: ...
    def suspend_identity(self, anchor: str) -> None: ...
    def revoke_identity(self, anchor: str) -> None: ...
    def reinstate_identity(self, anchor: str) -> None: ...
    def identity_status(self, anchor: str) -> int: ...
    def add_wallet(self, anchor: str, wallet: str, tier: int) -> None: ...
    def revoke_wallet(self, anchor: str, wallet: str) -> None: ...
    def rotate_operational_key(self, anchor: str, new_key: str) -> None: ...
    def initiate_recovery(self, anchor: str, new_key: str, deadline: int, recovery_sigs: list[bytes]) -> tuple[bytes, int]: ...
    def execute_recovery(self, anchor: str, new_key: str, deadline: int, nonce_used: int) -> None: ...
    def is_wallet_tier(self, wallet: str, anchor: str, tier: int) -> bool: ...
    def custodian_of(self, anchor: str) -> str: ...

    # assets
    def register_asset(self, asset_id: int, h3: str, meta_hash: str, asset_class: int,
                       sensitivity: int, sbu: int, project: int, owner: str) -> None: ...
    def add_asset_version(self, asset_id: int, new_h3: str, meta_hash: str) -> None: ...
    def asset_head(self, asset_id: int) -> str | None: ...
    def asset_info(self, asset_id: int) -> LocalAsset | None: ...
    def lock_asset(self, asset_id: int) -> None: ...
    def unlock_asset(self, asset_id: int) -> None: ...

    # nft
    def mint_nft(self, asset_id: int, to: str, soulbound: bool) -> None: ...
    def nft_owner(self, asset_id: int) -> str | None: ...
    def is_soulbound(self, asset_id: int) -> bool: ...
    def transfer(self, asset_id: int, frm: str, to: str) -> None: ...

    # dual control
    def schedule_s4(self, asset_id: int, frm: str, to: str, nonce: int, deadline: int,
                    holder_sig: bytes, custodian_sig: bytes) -> None: ...
    def execute_dual_control(self, asset_id: int, frm: str, to: str, nonce: int, deadline: int,
                             holder_sig: bytes, custodian_sig: bytes) -> None: ...

    # audit
    def anchor_seal(self, merkle_root: str, event_count: int) -> int: ...
    def ensure_seal(self, merkle_root: str, event_count: int) -> int: ...
    def verify_membership(self, seal_index: int, leaf: str, proof: list[str]) -> bool: ...
    def seal_root(self, seal_index: int) -> tuple[str, int] | None: ...


class LocalChainBackend:
    """In-memory rule-mirror of the contract set. Test/dev only."""

    mode = "local"

    def __init__(self, chain_id: int = 31337, s4_timelock: int = 86400, recovery_timelock: int = 0):
        self.chain_id = chain_id
        self.s4_timelock = s4_timelock
        self.recovery_timelock = recovery_timelock
        self.nft_verifying = LOCAL_NFT_ADDRESS
        self.did_verifying = "0x2222222222222222222222222222222222222222"
        self._identities: dict[str, LocalIdentity] = {}
        self._assets: dict[int, LocalAsset] = {}
        self._nft_owner: dict[int, str] = {}
        self._soulbound: set[int] = set()
        self._used_intents: set[bytes] = set()
        self._s4_exec_at: dict[bytes, int] = {}
        self._recovery_executes_at: dict[bytes, int] = {}
        self._seal_roots: list[tuple[str, int]] = []
        self._now = lambda: int(time.time())

    # ── identity ─────────────────────────────────────────────
    def register_identity(self, anchor, sbu, recovery_keys, custodian):
        a = anchor.lower()
        if a in self._identities:
            raise ChainError("exists")
        ident = LocalIdentity(status=STATUS_PROVISIONED, sbu=sbu, custodian=custodian,
                              recovery_keys=recovery_keys, threshold=2, controller=a)
        ident.wallets[a] = TIER_OPERATIONAL
        for k in recovery_keys:
            ident.wallets[k.lower()] = TIER_RECOVERY
        self._identities[a] = ident

    def _ident(self, anchor) -> LocalIdentity:
        i = self._identities.get(anchor.lower())
        if i is None:
            raise ChainError("not_registered")
        return i

    def activate_identity(self, anchor):
        i = self._ident(anchor)
        if i.status != STATUS_PROVISIONED:
            raise ChainError("bad_status")
        i.status = STATUS_ACTIVE

    def suspend_identity(self, anchor):
        i = self._ident(anchor)
        if i.status != STATUS_ACTIVE:
            raise ChainError("bad_status")
        i.status = STATUS_SUSPENDED

    def reinstate_identity(self, anchor):
        """Suspended -> Active (DIDRegistry.activateFromSuspension)."""
        i = self._ident(anchor)
        if i.status != STATUS_SUSPENDED:
            raise ChainError("bad_status")
        i.status = STATUS_ACTIVE

    def revoke_identity(self, anchor):
        i = self._ident(anchor)
        i.status = STATUS_REVOKED

    def identity_status(self, anchor) -> int:
        i = self._identities.get(anchor.lower())
        return i.status if i else -1

    def add_wallet(self, anchor, wallet, tier):
        i = self._ident(anchor)
        w = wallet.lower()
        if w in i.wallets:
            raise ChainError("wallet_taken")
        if tier in (0, TIER_OPERATIONAL):
            raise ChainError("bad_tier")
        i.wallets[w] = tier

    def revoke_wallet(self, anchor, wallet):
        i = self._ident(anchor)
        w = wallet.lower()
        if w not in i.wallets:
            raise ChainError("not_wallet")
        del i.wallets[w]

    def rotate_operational_key(self, anchor, new_key):
        # DIDRegistry has no single-party rotation: the operational key is replaced only
        # by threshold recovery (initiate_recovery / execute_recovery).
        self._ident(anchor)
        raise ChainError("rotation_requires_recovery")

    def initiate_recovery(self, anchor: str, new_key: str, deadline: int, recovery_sigs: list[bytes]) -> tuple[bytes, int]:
        i = self._ident(anchor)
        if self._now() > deadline:
            raise ChainError("expired")
        nonce = i.recovery_nonce
        signable = recovery_signable(anchor, new_key, nonce, deadline, self.chain_id, self.did_verifying)
        signers: set[str] = set()          # distinct recovery signers only
        for sig in recovery_sigs:
            try:
                signer = Account.recover_message(signable, signature=sig).lower()
                if i.wallets.get(signer) == TIER_RECOVERY:
                    signers.add(signer)
            except Exception:
                continue
        if len(signers) < i.threshold:
            raise ChainError("threshold_not_met")
        i.recovery_nonce += 1
        import hashlib
        tx_hash = hashlib.sha256(f"{anchor.lower()}|{new_key.lower()}|{deadline}|{nonce}".encode()).digest()
        self._recovery_executes_at[tx_hash] = self._now() + self.recovery_timelock
        return tx_hash, nonce

    def execute_recovery(self, anchor: str, new_key: str, deadline: int, nonce_used: int):
        i = self._ident(anchor)
        import hashlib
        tx_hash = hashlib.sha256(f"{anchor.lower()}|{new_key.lower()}|{deadline}|{nonce_used}".encode()).digest()
        unlock_at = self._recovery_executes_at.get(tx_hash)
        if unlock_at is None:
            raise ChainError("unknown_recovery_tx")
        if self._now() < unlock_at:
            raise ChainError("timelock_not_elapsed")
        old_k = (i.controller or anchor).lower()
        new_k = new_key.lower()
        if old_k in i.wallets:
            del i.wallets[old_k]
        i.controller = new_k
        i.wallets[new_k] = TIER_OPERATIONAL
        # status is unchanged: a suspended identity stays suspended until reinstated
        del self._recovery_executes_at[tx_hash]

    def is_wallet_tier(self, wallet, anchor, tier) -> bool:
        i = self._identities.get(anchor.lower())
        if not i:
            return False
        return i.wallets.get(wallet.lower()) == tier

    def custodian_of(self, anchor) -> str:
        return self._ident(anchor).custodian

    # ── assets ───────────────────────────────────────────────
    def register_asset(self, asset_id, h3, meta_hash, asset_class, sensitivity, sbu, project, owner):
        if asset_id in self._assets:
            raise ChainError("asset_exists")
        if sensitivity < 1 or sensitivity > 5:
            raise ChainError("bad_sensitivity")
        if self.identity_status(owner) != STATUS_ACTIVE:
            raise ChainError("owner_inactive")
        self._assets[asset_id] = LocalAsset(
            h3=h3, meta_hash=meta_hash, asset_class=asset_class, sensitivity=sensitivity,
            sbu=sbu, project=project, owner=owner.lower(), created_at=time.time(),
            head=h3,
        )

    def add_asset_version(self, asset_id, new_h3, meta_hash):
        a = self._assets.get(asset_id)
        if not a:
            raise ChainError("asset_not_found")
        if a.status != "active":
            raise ChainError("asset_locked")
        if not new_h3 or int(new_h3.removeprefix("0x") or "0", 16) == 0:
            raise ChainError("empty_h3")
        a.head = new_h3

    def asset_head(self, asset_id):
        a = self._assets.get(asset_id)
        return a.head if a else None

    def asset_info(self, asset_id):
        return self._assets.get(asset_id)

    def lock_asset(self, asset_id):
        a = self._assets.get(asset_id)
        if not a or a.status != "active":
            raise ChainError("not_found")
        a.status = "locked"

    def unlock_asset(self, asset_id):
        a = self._assets.get(asset_id)
        if not a or a.status != "locked":
            raise ChainError("not_found")
        a.status = "active"

    # ── nft ──────────────────────────────────────────────────
    def mint_nft(self, asset_id, to, soulbound):
        if asset_id not in self._assets:
            raise ChainError("not_registered")
        if asset_id in self._nft_owner:
            raise ChainError("already_minted")
        self._nft_owner[asset_id] = to.lower()
        if soulbound:
            self._soulbound.add(asset_id)

    def nft_owner(self, asset_id):
        return self._nft_owner.get(asset_id)

    def is_soulbound(self, asset_id: int) -> bool:
        return asset_id in self._soulbound

    def _require_transferable(self, asset_id, frm):
        a = self._assets.get(asset_id)
        if not a:
            raise ChainError("not_found")
        if asset_id in self._soulbound:
            raise ChainError("soulbound")
        if a.sensitivity >= 3:
            raise ChainError("dual_control_required")
        if a.status == "locked":
            raise ChainError("asset_locked")
        if self.identity_status(frm) != STATUS_ACTIVE:
            raise ChainError("inactive_identity")
        if self._nft_owner.get(asset_id) != frm.lower():
            raise ChainError("not_owner")

    def transfer(self, asset_id, frm, to):
        self._require_transferable(asset_id, frm)
        self._nft_owner[asset_id] = to.lower()
        self._assets[asset_id].owner = to.lower()

    # ── dual control (real signature verification) ───────────
    def _verify_intent(self, asset_id, frm, to, nonce, deadline, holder_sig, custodian_sig) -> bytes:
        a = self._assets.get(asset_id)
        if not a or a.sensitivity < 3 or asset_id in self._soulbound:
            raise ChainError("not_dual_control")
        if self._now() > deadline:
            raise ChainError("expired")
        if a.status == "locked":
            raise ChainError("asset_locked")
        if self.identity_status(frm) != STATUS_ACTIVE:
            raise ChainError("inactive_identity")
        if self._nft_owner.get(asset_id) != frm.lower():
            raise ChainError("not_owner")

        signable = intent_signable(asset_id, frm, to, nonce, deadline, self.chain_id, self.nft_verifying)
        try:
            holder = Account.recover_message(signable, signature=holder_sig).lower()
        except Exception:
            raise ChainError("bad_holder_sig")
        if not self.is_wallet_tier(holder, frm, TIER_ESCALATION):
            raise ChainError("holder_not_escalation")
        try:
            cust = Account.recover_message(signable, signature=custodian_sig).lower()
        except Exception:
            raise ChainError("bad_custodian_sig")
        if self._identities[frm.lower()].custodian.lower() != cust:
            raise ChainError("custodian_mismatch")

        import hashlib
        intent_id = hashlib.sha256(f"{asset_id}|{frm}|{to}|{nonce}|{deadline}".encode()).digest()
        if intent_id in self._used_intents:
            raise ChainError("replay")
        return intent_id

    def schedule_s4(self, asset_id, frm, to, nonce, deadline, holder_sig, custodian_sig):
        a = self._assets.get(asset_id)
        if not a or a.sensitivity != 4:
            raise ChainError("not_s4")
        intent_id = self._verify_intent(asset_id, frm, to, nonce, deadline, holder_sig, custodian_sig)
        self._s4_exec_at[intent_id] = self._now() + self.s4_timelock

    def execute_dual_control(self, asset_id, frm, to, nonce, deadline, holder_sig, custodian_sig):
        a = self._assets.get(asset_id)
        intent_id = self._verify_intent(asset_id, frm, to, nonce, deadline, holder_sig, custodian_sig)
        if a and a.sensitivity == 4:
            exec_at = self._s4_exec_at.get(intent_id)
            if not exec_at or self._now() < exec_at:
                raise ChainError("s4_timelock")
        self._used_intents.add(intent_id)
        self._nft_owner[asset_id] = to.lower()
        self._assets[asset_id].owner = to.lower()

    # ── audit anchor ─────────────────────────────────────────
    def anchor_seal(self, merkle_root, event_count):
        root = merkle_root.lower()
        if int(root.removeprefix("0x") or "0", 16) == 0:
            raise ChainError("empty_root")
        if any(r == root for r, _ in self._seal_roots):
            raise ChainError("root_already_anchored")
        self._seal_roots.append((root, int(event_count)))
        return len(self._seal_roots)

    def ensure_seal(self, merkle_root, event_count):
        """Anchor the root unless it is already anchored; return its seal index either way."""
        root = merkle_root.lower()
        for i, (r, _) in enumerate(self._seal_roots, start=1):
            if r == root:
                return i
        return self.anchor_seal(merkle_root, event_count)

    def verify_membership(self, seal_index, leaf, proof):
        from app.qil.ladder import verify_merkle_proof

        if not 1 <= seal_index <= len(self._seal_roots):
            raise ChainError("bad_proof")
        return verify_merkle_proof(leaf, proof, self._seal_roots[seal_index - 1][0])

    def seal_root(self, seal_index):
        if not 1 <= seal_index <= len(self._seal_roots):
            return None
        return self._seal_roots[seal_index - 1]


def _cs(addr: str) -> str:
    from web3 import Web3

    return Web3.to_checksum_address(addr)


class Web3ChainBackend:
    """Wraps the KavachChain relayer — authority = the deployed contracts.

    Every state change is simulated first, so a contract revert surfaces as
    ChainError(<snake_case custom error name>), like the in-memory mirror.
    """

    mode = "web3"

    def __init__(self, relayer):
        self.r = relayer
        self.chain_id = relayer.chain_id

    @property
    def nft_verifying(self):
        return self.r.nft.address

    @property
    def did_verifying(self):
        return self.r.did.address

    # ── identity ─────────────────────────────────────────────
    def register_identity(self, anchor, sbu, recovery_keys, custodian):
        self.r.register_identity(anchor, sbu, recovery_keys, custodian or "0x" + "00" * 20)

    def activate_identity(self, anchor):
        self.r.activate_identity(anchor)

    def suspend_identity(self, anchor):
        self.r.suspend_identity(anchor)

    def reinstate_identity(self, anchor):
        self.r._send(self.r.did.functions.activateFromSuspension(_cs(anchor)))

    def revoke_identity(self, anchor):
        self.r._send(self.r.did.functions.revoke(_cs(anchor)))

    def identity_status(self, anchor):
        rec = self.r.did.functions.dids(_cs(anchor)).call()   # (status, controller, thr, custodian, exists, ..)
        return rec[0] if rec[4] else -1                       # -1 = not registered, like the mirror

    def add_wallet(self, anchor, wallet, tier):
        self.r._send(self.r.did.functions.addWallet(_cs(anchor), _cs(wallet), tier))

    def revoke_wallet(self, anchor, wallet):
        self.r._send(self.r.did.functions.revokeWallet(_cs(anchor), _cs(wallet)))

    def rotate_operational_key(self, anchor, new_key):
        # no single-party rotation on-chain: only threshold recovery replaces the key
        raise ChainError("rotation_requires_recovery")

    def initiate_recovery(self, anchor: str, new_key: str, deadline: int,
                          recovery_sigs: list[bytes]) -> tuple[bytes, int]:
        tx = self.r._send(self.r.did.functions.initiateRecovery(
            _cs(anchor), _cs(new_key), deadline, recovery_sigs))
        # the contract keys the pending recovery by the post-increment nonce
        nonce = self.r.did.functions.recoveryNonces(_cs(anchor)).call()
        return bytes.fromhex(tx.removeprefix("0x")), nonce

    def execute_recovery(self, anchor: str, new_key: str, deadline: int, nonce_used: int):
        self.r._send(self.r.did.functions.executeRecovery(
            _cs(anchor), _cs(new_key), deadline, nonce_used))

    def is_wallet_tier(self, wallet, anchor, tier):
        return self.r.did.functions.isWalletTier(_cs(wallet), _cs(anchor), tier).call()

    def custodian_of(self, anchor):
        return self.r.did.functions.custodianOf(_cs(anchor)).call()

    # ── assets ───────────────────────────────────────────────
    def register_asset(self, asset_id, h3, meta_hash, asset_class, sensitivity, sbu, project, owner):
        self.r.register_asset(asset_id, h3, meta_hash, asset_class, sensitivity, sbu, project, owner)

    def add_asset_version(self, asset_id, new_h3, meta_hash):
        self.r.add_version(asset_id, new_h3, meta_hash)

    def asset_head(self, asset_id):
        head = self.r.asset_h3(asset_id)
        return None if int(head, 16) == 0 else head

    def asset_info(self, asset_id):
        rec = self.r.assets.functions.assets(asset_id).call()
        if rec[7] == 0:
            return None
        return LocalAsset(
            h3="0x" + rec[0].hex().removeprefix("0x"), meta_hash="0x" + rec[1].hex().removeprefix("0x"),
            asset_class=rec[2], sensitivity=rec[3], sbu=rec[4], project=rec[5], owner=rec[6].lower(),
            status="locked" if rec[7] == 2 else "active", created_at=float(rec[8]),
            head=self.r.asset_h3(asset_id),
        )

    def lock_asset(self, asset_id):
        self.r.lock_asset(asset_id)

    def unlock_asset(self, asset_id):
        self.r._send(self.r.assets.functions.unlockAsset(asset_id))

    # ── nft ──────────────────────────────────────────────────
    def mint_nft(self, asset_id, to, soulbound):
        self.r.mint_nft(asset_id, to, soulbound)

    def nft_owner(self, asset_id):
        try:
            return self.r.nft_owner(asset_id).lower()
        except Exception:
            return None

    def is_soulbound(self, asset_id: int) -> bool:
        try:
            return bool(self.r.nft.functions.isSoulbound(asset_id).call())
        except Exception:
            return False

    def transfer(self, asset_id, frm, to):
        # A standard ERC-721 transfer must be sent by the holder (or an approved operator).
        # The relayer is neither, so this reverts unless the holder approved it.
        self.r._send(self.r.nft.functions.transferFrom(_cs(frm), _cs(to), asset_id))

    # ── dual control ─────────────────────────────────────────
    def schedule_s4(self, asset_id, frm, to, nonce, deadline, holder_sig, custodian_sig):
        self.r._send(self.r.nft.functions.scheduleS4Transfer(
            asset_id, _cs(frm), _cs(to), nonce, deadline, holder_sig, custodian_sig))

    def execute_dual_control(self, asset_id, frm, to, nonce, deadline, holder_sig, custodian_sig):
        self.r.execute_dual_control_transfer(asset_id, frm, to, nonce, deadline, holder_sig, custodian_sig)

    # ── audit anchor ─────────────────────────────────────────
    def anchor_seal(self, merkle_root, event_count):
        self.r.anchor_seal(merkle_root, event_count)
        return self.r.seal_index_of_root(merkle_root)

    def ensure_seal(self, merkle_root, event_count):
        """Anchor the root unless it is already anchored; return its seal index either way.

        A seal transaction can be accepted by the node and confirmed only after the caller
        stopped waiting (for example while the validators had no quorum). Retrying must not
        fail on RootAlreadyAnchored then, so the sealer first asks the contract.
        """
        idx = self.r.seal_index_of_root(merkle_root)
        return idx if idx else self.anchor_seal(merkle_root, event_count)

    def verify_membership(self, seal_index, leaf, proof):
        from web3.exceptions import ContractCustomError, ContractLogicError

        try:
            return self.r.verify_membership(seal_index, leaf, proof)
        except (ContractCustomError, ContractLogicError) as e:
            raise ChainError(self.r._reason(e)) from e

    def seal_root(self, seal_index):
        """(merkleRoot, eventCount) of an anchored seal, read from the contract."""
        rec = self.r.audit.functions.seals(seal_index).call()   # (seal, prevSeal, root, count, at)
        root = "0x" + rec[2].hex().removeprefix("0x")
        return None if int(root, 16) == 0 else (root, int(rec[3]))
