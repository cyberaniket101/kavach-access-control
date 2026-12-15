"""Builders for the environments the end-to-end scenario runs in."""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from contextlib import contextmanager

from eth_account import Account

from app.chain.backend import LocalChainBackend, Web3ChainBackend
from app.chain.deploy import Deployer
from app.chain.relayer import KavachChain, contracts_dir
from app.runtime import Container
from e2e_scenario import Env

# anvil's first well-known development key (public test value, holds no real funds)
ANVIL_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"


def artifacts_built() -> bool:
    return (contracts_dir() / "AuditAnchor.sol" / "AuditAnchor.json").exists()


def anvil_binary() -> str | None:
    return os.environ.get("KAVACH_ANVIL") or shutil.which("anvil")


def mirror_env(timelock: int = 2) -> Env:
    chain = LocalChainBackend(s4_timelock=timelock, recovery_timelock=timelock)
    c = Container(chain=chain)
    return Env(kind="mirror", container=c, chain=chain, gov=chain, timelock=timelock, settle=0.3,
               holder_transfer=lambda holder, asset_id, to: chain.transfer(asset_id, holder.address, to))


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def anvil(chain_id: int = 31337):
    """A single-node development chain with zero gas price, so test wallets need no balance."""
    port = _free_port()
    proc = subprocess.Popen(
        [anvil_binary(), "--port", str(port), "--chain-id", str(chain_id), "--gas-price", "0",
         "--block-base-fee-per-gas", "0", "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        from web3 import Web3

        for _ in range(100):
            if Web3(Web3.HTTPProvider(url)).is_connected():
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("anvil did not start")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def chain_env(kind: str, rpc_url: str, chain_id: int, deployer_key: str, *, timelock: int = 2,
              settle: float = 1.5, receipt_timeout: int = 60, id_base: int = 0,
              gas_price: int | None = 0, automine: bool = False) -> tuple[Env, dict]:
    """Deploy a fresh contract set and wire a Container to it through a low-privilege relayer.

    The test networks run with a zero gas price, so the relayer, the holders and the
    stranger key need no balance; pass gas_price=None to use the node's price instead.
    """
    relayer_key = Account.create().key.hex()
    relayer_addr = Account.from_key(relayer_key).address
    deployment = Deployer(rpc_url, chain_id, deployer_key, receipt_timeout, gas_price).deploy_all(
        relayer_addr, recovery_timelock=timelock, privileged_recovery_timelock=timelock, s4_timelock=timelock)
    addresses = deployment["addresses"]

    def handle(key: str) -> Web3ChainBackend:
        return Web3ChainBackend(KavachChain(rpc_url, chain_id, key, addresses, receipt_timeout, gas_price))

    chain, gov = handle(relayer_key), handle(deployer_key)
    c = Container(chain=chain)

    def holder_transfer(holder, asset_id, to):
        h = handle(holder.key.hex())
        h.transfer(asset_id, holder.address, to)       # sent and signed by the holder itself
        chain.r.receipts.append(dict(h.r.receipts[-1], label="transferFrom (holder)"))

    env = Env(kind=kind, container=c, chain=chain, gov=gov, timelock=timelock, settle=settle,
              holder_transfer=holder_transfer, as_key=lambda acct: handle(acct.key.hex()), id_base=id_base)
    if automine:
        # A development chain gives each new block a timestamp at least one second after the
        # previous one, so a burst of transactions pushes chain time ahead of the wall clock
        # and a wall-clock wait no longer guarantees that a timelock has passed. Advance the
        # chain clock explicitly by the timelock, then mine a block so the next call sees it.
        def advance() -> None:
            rpc = chain.r.w3.provider.make_request
            rpc("evm_increaseTime", [timelock + 1])
            rpc("evm_mine", [])

        env.after_wait = advance
    return env, deployment
