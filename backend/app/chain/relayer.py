"""Chain relayer — web3.py bindings for the KAVACH contracts.

Reads ABIs from the Foundry `out/` artifacts so the bindings cannot drift from
the compiled contracts. The relayer key is a LOW-privilege service identity
(operational roles only — never DEFAULT_ADMIN or GOVERNANCE); per the
architecture the backend is an orchestrator, not an authority.

Artifact location: $KAVACH_CONTRACTS_OUT, else <repo>/contracts/out.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from eth_account import Account
from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError
from web3.middleware import ExtraDataToPOAMiddleware

from app.chain.errors import ChainError


def contracts_dir() -> Path:
    env = os.environ.get("KAVACH_CONTRACTS_OUT")
    return Path(env) if env else Path(__file__).resolve().parents[3] / "contracts" / "out"


_ARTIFACT = {
    "DIDRegistry": "DIDRegistry.sol/DIDRegistry.json",
    "ScopedAccessControl": "ScopedAccessControl.sol/ScopedAccessControl.json",
    "AssetRegistry": "AssetRegistry.sol/AssetRegistry.json",
    "AssetNFT": "AssetNFT.sol/AssetNFT.json",
    "AuditAnchor": "AuditAnchor.sol/AuditAnchor.json",
}
ZERO_ADDRESS = "0x" + "00" * 20


def load_artifact(name: str) -> dict:
    path = contracts_dir() / _ARTIFACT[name]
    if not path.exists():
        raise FileNotFoundError(f"artifact not found — run `forge build` in contracts/: {path}")
    return json.loads(path.read_text())


def _load_abi(name: str) -> list[dict]:
    return load_artifact(name)["abi"]


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name.rstrip("_")).lower()


def _error_selectors() -> dict[str, str]:
    """4-byte selector -> snake_case name, for every custom error in the contract ABIs."""
    out: dict[str, str] = {}
    for name in _ARTIFACT:
        try:
            abi = _load_abi(name)
        except FileNotFoundError:
            continue
        for item in abi:
            if item.get("type") == "error":
                sig = f"{item['name']}({','.join(i['type'] for i in item['inputs'])})"
                out[Web3.keccak(text=sig)[:4].hex().removeprefix("0x")] = _snake(item["name"])
    return out


class KavachChain:
    def __init__(self, rpc_url: str, chain_id: int, relayer_key: str, addresses: dict[str, str],
                 receipt_timeout: int = 60, gas_price: int | None = None):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        if not self.w3.is_connected():
            raise ConnectionError(f"cannot reach chain at {rpc_url}")
        # QBFT/IBFT/Clique blocks carry validator data in extraData (> 32 bytes)
        self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)
        self.chain_id = chain_id
        self.account = Account.from_key(relayer_key)
        self.addresses = addresses
        self.receipt_timeout = receipt_timeout
        self.gas_price = gas_price                    # None = ask the node; 0 on free-gas networks
        self.receipts: list[dict[str, Any]] = []      # (label, gasUsed, block, latency) per tx
        self._errors = _error_selectors()
        # normalize keys: accept both 'didregistry' and 'did_registry' forms
        norm = {k.lower().replace("_", ""): v for k, v in addresses.items()}
        self.did = self._bind("DIDRegistry", norm.get("didregistry", ""))
        self.access = self._bind("ScopedAccessControl", norm.get("accesscontrol", "")
                                 or norm.get("scopedaccesscontrol", ""))
        self.assets = self._bind("AssetRegistry", norm.get("assetregistry", ""))
        self.nft = self._bind("AssetNFT", norm.get("assetnft", ""))
        self.audit = self._bind("AuditAnchor", norm.get("auditanchor", ""))

    def _bind(self, name: str, addr: str):
        if not addr:
            return None
        return self.w3.eth.contract(address=Web3.to_checksum_address(addr), abi=_load_abi(name))

    # ── revert decoding ───────────────────────────────────────
    def _reason(self, exc: Exception) -> str:
        data = getattr(exc, "data", None)
        if isinstance(data, dict):                      # some clients nest it
            data = data.get("data") or data.get("result")
        if isinstance(data, (bytes, bytearray)):
            data = data.hex()
        if isinstance(data, str) and len(data.removeprefix("0x")) >= 8:
            name = self._errors.get(data.removeprefix("0x")[:8].lower())
            if name:
                return name
        msg = getattr(exc, "message", None) or str(exc)
        return str(msg).replace("execution reverted: ", "").strip() or "reverted"

    # ── tx helper ─────────────────────────────────────────────
    def _send(self, contract_fn, label: str = "") -> str:
        """Simulate (to obtain gas and a decoded revert reason), sign, send, wait."""
        import time

        frm = self.account.address
        try:
            gas = contract_fn.estimate_gas({"from": frm})
        except (ContractCustomError, ContractLogicError) as e:
            raise ChainError(self._reason(e)) from e
        tx = contract_fn.build_transaction({
            "from": frm,
            "nonce": self.w3.eth.get_transaction_count(frm, "pending"),
            "gas": int(gas * 1.25) + 20_000,
            "gasPrice": self.w3.eth.gas_price if self.gas_price is None else self.gas_price,
            "chainId": self.chain_id,
        })
        signed = self.account.sign_transaction(tx)
        raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
        t0 = time.perf_counter()
        h = self.w3.eth.send_raw_transaction(raw)
        receipt = self.w3.eth.wait_for_transaction_receipt(h, timeout=self.receipt_timeout,
                                                           poll_latency=0.05)
        if receipt.status != 1:
            raise ChainError("reverted")
        self.receipts.append({"label": label or contract_fn.fn_name, "gas_used": receipt.gasUsed,
                              "block": receipt.blockNumber,
                              "latency_s": time.perf_counter() - t0})
        return "0x" + h.hex().removeprefix("0x")

    # ── identity ops ──────────────────────────────────────────
    def register_identity(self, anchor: str, sbu_id: int, recovery_keys: list[str], custodian: str) -> str:
        return self._send(
            self.did.functions.registerIdentity(
                Web3.to_checksum_address(anchor), sbu_id,
                [Web3.to_checksum_address(k) for k in recovery_keys],
                Web3.to_checksum_address(custodian) if custodian else ZERO_ADDRESS,
            )
        )

    def activate_identity(self, anchor: str) -> str:
        return self._send(self.did.functions.activate(Web3.to_checksum_address(anchor)))

    def suspend_identity(self, anchor: str) -> str:
        return self._send(self.did.functions.suspend(Web3.to_checksum_address(anchor)))

    def identity_status(self, anchor: str) -> int:
        return self.did.functions.statusOf(Web3.to_checksum_address(anchor)).call()

    # ── asset ops ─────────────────────────────────────────────
    def register_asset(self, asset_id: int, h3: str, meta_hash: str, asset_class: int,
                       sensitivity: int, sbu: int, project: int, owner: str) -> str:
        return self._send(
            self.assets.functions.registerAsset(
                asset_id, bytes.fromhex(h3.removeprefix("0x")),
                bytes.fromhex(meta_hash.removeprefix("0x")),
                asset_class, sensitivity, sbu, project,
                Web3.to_checksum_address(owner),
            )
        )

    def add_version(self, asset_id: int, new_h3: str, meta_hash: str) -> str:
        return self._send(
            self.assets.functions.addVersion(
                asset_id, bytes.fromhex(new_h3.removeprefix("0x")),
                bytes.fromhex(meta_hash.removeprefix("0x")),
            )
        )

    def asset_h3(self, asset_id: int) -> str:
        """Current version head (the H3 a reader must verify against)."""
        return "0x" + self.assets.functions.versionHead(asset_id).call().hex().removeprefix("0x")

    def lock_asset(self, asset_id: int) -> str:
        return self._send(self.assets.functions.lockAsset(asset_id))

    # ── nft ops ───────────────────────────────────────────────
    def mint_nft(self, asset_id: int, to: str, soulbound: bool) -> str:
        return self._send(
            self.nft.functions.mint(asset_id, Web3.to_checksum_address(to), soulbound)
        )

    def nft_owner(self, asset_id: int) -> str:
        return self.nft.functions.ownerOf(asset_id).call()

    def transfer_intent_domain(self) -> dict:
        """EIP-712 domain for TransferIntent signing (client-side)."""
        if self.nft is None:
            raise RuntimeError("AssetNFT not bound")
        return {
            "name": "KAVACH-AssetNFT", "version": "1",
            "chainId": self.chain_id, "verifyingContract": self.nft.address,
        }

    def transfer_intent_types(self) -> list[dict]:
        return [
            {"name": "assetId", "type": "uint256"},
            {"name": "from", "type": "address"},
            {"name": "to", "type": "address"},
            {"name": "nonce", "type": "uint256"},
            {"name": "deadline", "type": "uint256"},
        ]

    def execute_dual_control_transfer(self, asset_id: int, frm: str, to: str, nonce: int,
                                      deadline: int, holder_sig: bytes, custodian_sig: bytes) -> str:
        return self._send(
            self.nft.functions.executeDualControlTransfer(
                asset_id, Web3.to_checksum_address(frm), Web3.to_checksum_address(to),
                nonce, deadline, holder_sig, custodian_sig,
            )
        )

    # ── audit anchoring ───────────────────────────────────────
    def anchor_seal(self, merkle_root_hex: str, event_count: int) -> str:
        return self._send(
            self.audit.functions.anchorSeal(
                bytes.fromhex(merkle_root_hex.removeprefix("0x")), event_count
            )
        )

    def seal_count(self) -> int:
        return self.audit.functions.sealCount().call()

    def seal_index_of_root(self, merkle_root_hex: str) -> int:
        return self.audit.functions.sealIndexOfRoot(
            bytes.fromhex(merkle_root_hex.removeprefix("0x"))).call()

    def verify_membership(self, seal_index: int, leaf: str, proof: list[str]) -> bool:
        return self.audit.functions.verifyMembership(
            seal_index, bytes.fromhex(leaf.removeprefix("0x")),
            [bytes.fromhex(p.removeprefix("0x")) for p in proof],
        ).call()
