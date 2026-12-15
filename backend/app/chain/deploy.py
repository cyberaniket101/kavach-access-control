"""Deploy the KAVACH contract set to an EVM chain and separate governance from the relayer.

The deployer (governance) key ends up with every administrative role. The relayer —
the key the policy service holds — is granted operational roles only:

    DIDRegistry    REGISTRAR, SUSPENDER
    AssetRegistry  MINTER, LOCKER
    AssetNFT       MINTER
    AuditAnchor    SEALER

It holds no DEFAULT_ADMIN or GOVERNANCE role, so it cannot add wallets, change timelocks,
pause contracts or grant roles. Used by the integration tests and by local demos:

    python -m app.chain.deploy --rpc http://127.0.0.1:8545 --chain-id 31337 \\
        --deployer-key 0x... --relayer 0x...
"""
from __future__ import annotations

import argparse
import json
import time
from typing import Any

from eth_account import Account
from web3 import Web3

from app.chain.relayer import load_artifact

RELAYER_ROLES = {
    "did_registry": ["REGISTRAR_ROLE", "SUSPENDER_ROLE"],
    "asset_registry": ["MINTER_ROLE", "LOCKER_ROLE"],
    "asset_nft": ["MINTER_ROLE"],
    "audit_anchor": ["SEALER_ROLE"],
}
_NAMES = {
    "did_registry": "DIDRegistry", "access_control": "ScopedAccessControl",
    "asset_registry": "AssetRegistry", "asset_nft": "AssetNFT", "audit_anchor": "AuditAnchor",
}


class Deployer:
    def __init__(self, rpc_url: str, chain_id: int, deployer_key: str, receipt_timeout: int = 120,
                 gas_price: int | None = None):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        if not self.w3.is_connected():
            raise ConnectionError(f"cannot reach chain at {rpc_url}")
        self.chain_id = chain_id
        self.account = Account.from_key(deployer_key)
        self.receipt_timeout = receipt_timeout
        self.gas_price = gas_price
        self.gas: dict[str, int] = {}

    def _send(self, tx_builder, label: str):
        tx = tx_builder.build_transaction({
            "from": self.account.address,
            "nonce": self.w3.eth.get_transaction_count(self.account.address, "pending"),
            "gasPrice": self.w3.eth.gas_price if self.gas_price is None else self.gas_price,
            "chainId": self.chain_id,
        })
        tx["gas"] = int(tx["gas"] * 1.2) + 20_000
        signed = self.account.sign_transaction(tx)
        h = self.w3.eth.send_raw_transaction(signed.raw_transaction)
        rcpt = self.w3.eth.wait_for_transaction_receipt(h, timeout=self.receipt_timeout, poll_latency=0.05)
        if rcpt.status != 1:
            raise RuntimeError(f"{label}: transaction reverted")
        self.gas[label] = rcpt.gasUsed
        return rcpt

    def _deploy(self, name: str, *args: Any):
        art = load_artifact(name)
        factory = self.w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"]["object"])
        rcpt = self._send(factory.constructor(*args), f"deploy {name}")
        return self.w3.eth.contract(address=rcpt.contractAddress, abi=art["abi"])

    def deploy_all(self, relayer: str, *, recovery_timelock: int | None = None,
                   privileged_recovery_timelock: int | None = None,
                   s4_timelock: int | None = None) -> dict[str, Any]:
        t0 = time.time()
        did = self._deploy("DIDRegistry")
        access = self._deploy("ScopedAccessControl")
        assets = self._deploy("AssetRegistry", did.address)
        nft = self._deploy("AssetNFT", assets.address, did.address)
        audit = self._deploy("AuditAnchor")
        contracts = {"did_registry": did, "access_control": access, "asset_registry": assets,
                     "asset_nft": nft, "audit_anchor": audit}

        relayer = Web3.to_checksum_address(relayer)
        for key, roles in RELAYER_ROLES.items():
            for role in roles:
                role_id = getattr(contracts[key].functions, role)().call()
                self._send(contracts[key].functions.grantRole(role_id, relayer), f"grant {_NAMES[key]}.{role}")

        # shorter timelocks are for test networks only; production keeps 24 h / 48 h / 24 h
        if recovery_timelock is not None or privileged_recovery_timelock is not None:
            self._send(did.functions.setRecoveryTimelocks(
                recovery_timelock if recovery_timelock is not None else 24 * 3600,
                privileged_recovery_timelock if privileged_recovery_timelock is not None else 48 * 3600,
            ), "set recovery timelocks")
        if s4_timelock is not None:
            self._send(nft.functions.setS4Timelock(s4_timelock), "set S4 timelock")

        return {
            "addresses": {k: c.address for k, c in contracts.items()},
            "deployer": self.account.address, "relayer": relayer,
            "gas": dict(self.gas), "elapsed_s": round(time.time() - t0, 2),
        }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rpc", default="http://127.0.0.1:8545")
    ap.add_argument("--chain-id", type=int, default=31337)
    ap.add_argument("--deployer-key", required=True, help="governance key (never the relayer key)")
    ap.add_argument("--relayer", required=True, help="address of the policy service's relayer key")
    a = ap.parse_args()
    out = Deployer(a.rpc, a.chain_id, a.deployer_key).deploy_all(a.relayer)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
