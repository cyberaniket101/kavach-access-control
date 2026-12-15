"""A local Hyperledger Besu QBFT network for the integration run.

Starts N validators on one host (default 4, which tolerates one faulty validator), with a
zero gas price and static peering. Validators can be stopped and restarted to inject faults.

    with BesuQbftNetwork("/path/to/besu/bin/besu") as net:
        net.rpc(0)            # http://127.0.0.1:<port> of validator 0
        net.stop(3); net.start(3)

All validators share one machine, so this exercises the consensus protocol and the
contracts under it, not a wide-area deployment.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from web3 import Web3

CHAIN_ID = 1337

# Note: with cancunTime set, Besu logs "Invalid system call address" for the EIP-4788
# beacon-roots contract on every block, because a private QBFT network has no such
# contract. The message is harmless here; blocks are produced and imported normally.


def _free_ports(n: int) -> list[int]:
    socks = [socket.socket() for _ in range(n)]
    try:
        for s in socks:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


class BesuQbftNetwork:
    def __init__(self, besu_bin: str, validators: int = 4, block_period: int = 1,
                 request_timeout: int = 4, workdir: str | None = None, heap_mb: int = 384):
        self.besu = besu_bin
        self.n = validators
        self.block_period = block_period
        self.request_timeout = request_timeout
        self.heap_mb = heap_mb
        self._own_dir = workdir is None
        self.dir = Path(workdir or tempfile.mkdtemp(prefix="kavach-besu-"))
        self.procs: list[subprocess.Popen | None] = [None] * validators
        ports = _free_ports(2 * validators)
        self.rpc_ports, self.p2p_ports = ports[:validators], ports[validators:]

    # ── setup ─────────────────────────────────────────────────
    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env["BESU_OPTS"] = f"-Xmx{self.heap_mb}m"
        return env

    def generate(self) -> None:
        cfg = {
            "genesis": {
                "config": {
                    "chainId": CHAIN_ID, "berlinBlock": 0, "londonBlock": 0, "shanghaiTime": 0,
                    "cancunTime": 0, "zeroBaseFee": True,
                    "qbft": {"blockperiodseconds": self.block_period, "epochlength": 30000,
                             "requesttimeoutseconds": self.request_timeout},
                },
                "nonce": "0x0", "timestamp": "0x58ee40ba", "gasLimit": "0x1c9c380", "difficulty": "0x1",
                "mixHash": "0x63746963616c2062797a616e74696e65206661756c7420746f6c6572616e6365",
                "coinbase": "0x0000000000000000000000000000000000000000", "alloc": {},
            },
            "blockchain": {"nodes": {"generate": True, "count": self.n}},
        }
        (self.dir / "qbftConfig.json").write_text(json.dumps(cfg))
        out = self.dir / "networkFiles"
        if out.exists():
            shutil.rmtree(out)
        subprocess.run([self.besu, "operator", "generate-blockchain-config",
                        f"--config-file={self.dir / 'qbftConfig.json'}", f"--to={out}",
                        "--private-key-file-name=key"],
                       check=True, capture_output=True, env=self._env())
        self.genesis = out / "genesis.json"
        key_dirs = sorted((out / "keys").iterdir())
        self.validators = [d.name for d in key_dirs]
        enodes = []
        for i, d in enumerate(key_dirs):
            node = self.dir / f"node{i}"
            node.mkdir(exist_ok=True)
            shutil.copy(d / "key", node / "key")
            pub = (d / "key.pub").read_text().strip().removeprefix("0x")
            enodes.append(f"enode://{pub}@127.0.0.1:{self.p2p_ports[i]}")
        for i in range(self.n):
            (self.dir / f"node{i}" / "static-nodes.json").write_text(
                json.dumps([e for j, e in enumerate(enodes) if j != i]))

    # ── node control ──────────────────────────────────────────
    def start(self, i: int) -> None:
        if self.procs[i] is not None and self.procs[i].poll() is None:
            return
        node = self.dir / f"node{i}"
        log = open(node / "besu.log", "ab")
        self.procs[i] = subprocess.Popen(
            [self.besu, f"--data-path={node}", f"--genesis-file={self.genesis}",
             "--rpc-http-enabled", "--rpc-http-api=ETH,NET,QBFT,WEB3", "--rpc-http-host=127.0.0.1",
             f"--rpc-http-port={self.rpc_ports[i]}", "--host-allowlist=*",
             "--p2p-host=127.0.0.1", f"--p2p-port={self.p2p_ports[i]}", "--discovery-enabled=false",
             "--min-gas-price=0", "--sync-mode=FULL", "--logging=WARN"],
            stdout=log, stderr=subprocess.STDOUT, env=self._env())

    def stop(self, i: int) -> None:
        p = self.procs[i]
        if p is not None and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=30)
            except subprocess.TimeoutExpired:
                p.kill()
        self.procs[i] = None

    def rpc(self, i: int = 0) -> str:
        return f"http://127.0.0.1:{self.rpc_ports[i]}"

    def w3(self, i: int = 0) -> Web3:
        from web3.middleware import ExtraDataToPOAMiddleware

        w3 = Web3(Web3.HTTPProvider(self.rpc(i), request_kwargs={"timeout": 10}))
        w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)   # QBFT extraData > 32 bytes
        return w3

    def running(self) -> list[int]:
        return [i for i, p in enumerate(self.procs) if p is not None and p.poll() is None]

    def height(self, i: int = 0) -> int:
        return self.w3(i).eth.block_number

    def wait_for_blocks(self, n: int = 2, node: int = 0, timeout: float = 180) -> float:
        """Wait until `node` has seen n more blocks; return the seconds waited."""
        t0 = time.time()
        start = None
        while time.time() - t0 < timeout:
            try:
                h = self.height(node)
                start = h if start is None else start
                if h >= start + n:
                    return time.time() - t0
            except Exception:
                pass
            time.sleep(0.25)
        raise TimeoutError(f"node {node} did not advance {n} blocks in {timeout}s")

    def stalled(self, node: int = 0, seconds: float = 8) -> bool:
        """True if `node` produced no block for `seconds`."""
        h = self.height(node)
        time.sleep(seconds)
        return self.height(node) == h

    def validator_set(self, node: int = 0) -> list[str]:
        return self.w3(node).provider.make_request("qbft_getValidatorsByBlockNumber", ["latest"])["result"]

    # ── lifecycle ─────────────────────────────────────────────
    def __enter__(self) -> "BesuQbftNetwork":
        self.generate()
        for i in range(self.n):
            self.start(i)
        self.wait_for_blocks(3)
        return self

    def __exit__(self, *exc) -> None:
        for i in range(self.n):
            self.stop(i)
        if self._own_dir:
            shutil.rmtree(self.dir, ignore_errors=True)


def find_besu() -> str | None:
    return os.environ.get("KAVACH_BESU") or shutil.which("besu")
