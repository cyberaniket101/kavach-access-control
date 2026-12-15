"""Microbenchmarks of the off-chain QIL / KAP / NETRA paths (deployed code).

Single process, wall-clock via perf_counter. Reports median and p95.
"""
from __future__ import annotations

import json
import platform
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

import _paths  # noqa: F401,E402  (adds backend/ to sys.path)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from app.audit.chain import AuditChain  # noqa: E402
from app.policy.kap import Context, Identity, KAPEngine, OpClass, Resource, RiskResult  # noqa: E402
from app.qil.ladder import (build_manifest, h1_of, h3_of, merkle_proof, merkle_root,  # noqa: E402
                            verify_ladder, verify_merkle_proof)
from netra_v2 import Netra  # noqa: E402
from sim import make_dataset  # noqa: E402

MiB = 1024 * 1024


def timeit(fn, reps, warm=2):
    for _ in range(warm): fn()
    t = np.empty(reps)
    for i in range(reps):
        a = time.perf_counter(); fn(); t[i] = time.perf_counter() - a
    return {"median": float(np.median(t)), "p95": float(np.quantile(t, 0.95)), "reps": reps}


def batched(fn, inner, reps):
    def run():
        for _ in range(inner): fn()
    r = timeit(run, reps)
    return {"median": r["median"] / inner, "p95": r["p95"] / inner, "reps": reps, "inner": inner}


def main():
    rng = np.random.default_rng(1)
    out = {"env": {"python": platform.python_version(), "machine": platform.machine(),
                   "cpu": subprocess.run("lscpu | grep 'Model name' | cut -d: -f2", shell=True, capture_output=True, text=True).stdout.strip(),
                   "cpus": int(subprocess.run("nproc", shell=True, capture_output=True, text=True).stdout)}}
    import sklearn, numpy, cryptography
    out["env"].update({"numpy": numpy.__version__, "scikit_learn": sklearn.__version__, "cryptography": cryptography.__version__})

    qil = {}
    meta = {"asset_id": 1, "type": 0, "sensitivity": 3, "sbu": 1, "project": 10, "owner": "0x" + "ab" * 20}
    for size in [1, 4, 16, 64]:
        data = rng.bytes(size * MiB)
        key = AESGCM.generate_key(256); nonce = rng.bytes(12)
        ct = nonce + AESGCM(key).encrypt(nonce, data, b"kavach-asset")
        m, h2 = build_manifest("1", "v1", ct, "application/octet-stream", "2026-12-01T00:00:00Z")
        h1 = h1_of(ct); h3 = h3_of(h1, h2, meta, None)
        reps = 30 if size <= 16 else 12
        qil[f"{size}MiB"] = {
            "aes_gcm_encrypt_s": timeit(lambda: AESGCM(key).encrypt(nonce, data, b"kavach-asset"), reps),
            "aes_gcm_decrypt_s": timeit(lambda: AESGCM(key).decrypt(nonce, ct[12:], b"kavach-asset"), reps),
            "h1_s": timeit(lambda: h1_of(ct), reps),
            "manifest_h2_s": timeit(lambda: build_manifest("1", "v1", ct, "application/octet-stream", "2026-12-01T00:00:00Z"), reps),
            "verify_ladder_s": timeit(lambda: verify_ladder(ct, m, h2, h3, meta, None, expected_h1_hex=h1), reps),
        }
    h1, h2 = "11" * 32, "22" * 32
    qil["h3_anchor_s"] = batched(lambda: h3_of(h1, h2, meta, None), 1000, 30)
    for n in [100, 500, 1000]:
        leaves = ["0x" + rng.bytes(32).hex() for _ in range(n)]
        root = merkle_root(leaves); proof = merkle_proof(leaves, n // 3)
        qil[f"merkle_root_{n}_s"] = timeit(lambda: merkle_root(leaves), 50)
        qil[f"merkle_proof_gen_{n}_s"] = timeit(lambda: merkle_proof(leaves, n // 3), 50)
        qil[f"merkle_proof_verify_{n}_s"] = batched(lambda: verify_merkle_proof(leaves[n // 3], proof, root), 200, 30)
        qil[f"merkle_proof_len_{n}"] = len(proof)
    ch = AuditChain()
    def append(): ch.append(actor_did="did:1", action="asset_read", decision="ALLOW", resource="1001", risk_score=12)
    qil["audit_append_s"] = batched(append, 1000, 20)
    ch2 = AuditChain()
    for _ in range(10_000): ch2.append(actor_did="did:1", action="asset_read", decision="ALLOW", resource="1001")
    qil["audit_verify_chain_10k_events_s"] = timeit(lambda: ch2.verify_chain(), 10)
    ch3 = AuditChain()
    for _ in range(500): ch3.append(actor_did="did:1", action="asset_read", decision="ALLOW", resource="1001")
    def seal():
        ch3._seals.clear(); ch3.seal()
    qil["audit_seal_500_events_s"] = timeit(seal, 50)
    out["qil"] = qil

    class Fixed:
        def score(self, *a): return RiskResult(score=20)
    kap = KAPEngine(Fixed())
    ident = Identity(did="0x" + "11" * 20, status="ACTIVE", roles=[{"role": "engineer", "sbu": 1, "project": 10}], clearance=4)
    res = Resource(resource_id="1001", sbu=1, project=10, sensitivity=3, required_roles=["engineer"])
    res_deny = Resource(resource_id="1002", sbu=2, project=10, sensitivity=5, required_roles=["admin"])
    ctx = Context(session_valid=True, now=time.time())
    out["kap"] = {"decide_allow_path_s": batched(lambda: kap.decide(ident, "asset_read", OpClass.READ, res, ctx), 2000, 30),
                  "decide_policy_deny_path_s": batched(lambda: kap.decide(ident, "asset_read", OpClass.READ, res_deny, ctx), 2000, 30)}

    d = make_dataset(0)
    model = Netra(seed=0).fit(d.Xtr, d.utr, d.pop.n)
    x1, u1 = d.Xte[:1], d.ute[:1]
    out["netra"] = {"fit_s": timeit(lambda: Netra(seed=0).fit(d.Xtr, d.utr, d.pop.n), 5, warm=0),
                    "train_windows": int(len(d.Xtr)),
                    "score_single_window_s": timeit(lambda: Netra.hybrid(*model.components(x1, u1)), 300),
                    "score_batch_per_window_s": {k: v / len(d.Xte) for k, v in timeit(lambda: Netra.hybrid(*model.components(d.Xte, d.ute)), 10).items() if k != "reps"},
                    "batch_windows": int(len(d.Xte))}
    json.dump(out, open("results/perf_results.json", "w"), indent=1)

    def ms(r): return f"{r['median']*1e3:9.3f} ms (p95 {r['p95']*1e3:.3f})"
    print(out["env"])
    for size in [1, 4, 16, 64]:
        q = qil[f"{size}MiB"]
        print(f"{size:3d} MiB  enc {ms(q['aes_gcm_encrypt_s'])}  dec {ms(q['aes_gcm_decrypt_s'])}  H1 {ms(q['h1_s'])}  H2 {ms(q['manifest_h2_s'])}  verify {ms(q['verify_ladder_s'])}")
    for k, v in qil.items():
        if isinstance(v, dict) and "median" in v: print(f"{k:36s} {v['median']*1e6:10.2f} us  p95 {v['p95']*1e6:.2f}")
    for k, v in out["kap"].items(): print(f"{k:36s} {v['median']*1e6:10.2f} us  p95 {v['p95']*1e6:.2f}")
    n = out["netra"]
    print("netra fit", ms(n["fit_s"]), "single", ms(n["score_single_window_s"]), "batch/window us", n["score_batch_per_window_s"]["median"] * 1e6)


if __name__ == "__main__":
    main()
