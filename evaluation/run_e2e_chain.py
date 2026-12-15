"""Integrated run: the backend against deployed contracts, on anvil and on Besu QBFT.

1. Runs the end-to-end scenario (backend/tests/e2e_scenario.py) on the in-memory mirror,
   on a single-node development chain (anvil) and on a 4-validator Besu QBFT network, and
   checks that all three accept and refuse exactly the same steps.
2. On Besu, measures confirmation latency and gas of real transactions, checks that all
   validators hold the same anchored state, and injects validator faults:
     - one of four validators stopped   -> the network keeps sealing
     - two of four stopped              -> no quorum: writes stall, reads still verify
     - validators restarted             -> the pending seal is confirmed, nothing is lost
     - the service's RPC node stopped   -> requests fail (no stale answer); failover works

Needs `forge build` artifacts, `anvil` on PATH (or $KAVACH_ANVIL) and Besu ($KAVACH_BESU or
`besu` on PATH, Java 21+). Either chain is skipped if its binary is missing.

    python run_e2e_chain.py [--skip-besu] [--skip-anvil]
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

import _paths  # noqa: F401  (adds backend/ to sys.path)

sys.path.insert(0, str(Path(_paths.__file__).resolve().parent.parent / "backend" / "tests"))

from eth_account import Account  # noqa: E402

from app.chain.backend import Web3ChainBackend  # noqa: E402
from app.chain.relayer import KavachChain  # noqa: E402
from besu_qbft import CHAIN_ID, BesuQbftNetwork, find_besu  # noqa: E402
from e2e_env import ANVIL_KEY, anvil, anvil_binary, artifacts_built, chain_env, mirror_env  # noqa: E402
from e2e_scenario import run_scenario  # noqa: E402


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(q * (len(xs) - 1))))]


def summarize_receipts(receipts):
    by = {}
    for r in receipts:
        by.setdefault(r["label"], []).append(r)
    gas = {k: {"n": len(v), "gas_median": int(statistics.median(x["gas_used"] for x in v)),
               "gas_max": max(x["gas_used"] for x in v)} for k, v in sorted(by.items())}
    lat = [r["latency_s"] for r in receipts]
    return gas, {"n": len(lat), "median_s": round(statistics.median(lat), 3), "p95_s": round(pct(lat, 0.95), 3),
                 "max_s": round(max(lat), 3)}


def trace_summary(trace, mirror_steps):
    n = len(mirror_steps)
    return {
        "steps": len(trace.steps),
        "accepted": sum(o == "ok" for _, o in trace.steps),
        "refused": sum(o == "refused" for _, o in trace.steps),
        "state_checks": trace.checks,
        "agrees_with_mirror": trace.steps[:n] == mirror_steps,
        "authority_steps_refused": sum(o == "refused" for _, o in trace.steps[n:]),
        "authority_steps": len(trace.steps) - n,
    }


def run_anvil(mirror_steps):
    with anvil() as url:
        env, deployment = chain_env("anvil", url, 31337, ANVIL_KEY, settle=0.5, automine=True)
        trace = run_scenario(env)
        gas, _ = summarize_receipts(env.chain.r.receipts + env.gov.r.receipts)
        return dict(trace_summary(trace, mirror_steps), gas_by_call=gas, deploy_gas=deployment["gas"],
                    refusal_reasons=trace.reasons)


def seal_batches(env, batches, events, label):
    c, lat = env.container, []
    for i in range(batches):
        for j in range(events):
            c.audit.append(actor_did="did:kavach:load", action="asset_read", decision="ALLOW",
                           resource=f"{label}-{i}-{j}", risk_score=j % 100)
        t0 = time.perf_counter()
        rec = c.seal_audit()
        lat.append(time.perf_counter() - t0)
        assert env.chain.seal_root(rec.index) == (rec.merkle_root, rec.event_count)
    return {"batches": batches, "events_per_batch": events, "median_s": round(statistics.median(lat), 3),
            "p95_s": round(pct(lat, 0.95), 3), "max_s": round(max(lat), 3)}


def run_besu(mirror_steps, besu_bin, block_period):
    out = {"validators": 4, "block_period_s": block_period, "client": "Hyperledger Besu (QBFT)"}
    with BesuQbftNetwork(besu_bin, validators=4, block_period=block_period) as net:
        out["client_version"] = net.w3().client_version
        out["validator_set_size"] = len(net.validator_set())
        deployer = Account.create()
        env, deployment = chain_env("besu-qbft", net.rpc(0), CHAIN_ID, deployer.key.hex(),
                                    timelock=3, settle=2 * block_period + 1, receipt_timeout=90)
        c, chain = env.container, env.chain
        relayer_key, addresses = chain.r.account.key.hex(), deployment["addresses"]

        t0 = time.time()
        trace = run_scenario(env)
        out["scenario"] = dict(trace_summary(trace, mirror_steps), elapsed_s=round(time.time() - t0, 1))
        scenario_receipts = chain.r.receipts + env.gov.r.receipts
        gas, lat = summarize_receipts(scenario_receipts)
        out["scenario"]["gas_by_call"], out["scenario"]["tx_confirmation"] = gas, lat
        out["scenario"]["transactions"] = [
            {"call": r["label"], "gas_used": r["gas_used"], "block": r["block"],
             "confirmation_s": round(r["latency_s"], 3)} for r in sorted(scenario_receipts, key=lambda r: r["block"])]
        out["deploy_gas"] = deployment["gas"]
        print("besu scenario:", {k: v for k, v in out["scenario"].items() if k not in ("gas_by_call",)}, flush=True)

        c.seal_audit()                                       # flush the scenario's last event
        # ── sealing workload, all validators up ──────────────────────
        out["seal_all_validators"] = seal_batches(env, 10, 500, "base")
        seal_rcpts = [r for r in chain.r.receipts if r["label"] == "anchorSeal"]
        out["seal_gas_500_events"] = int(statistics.median(r["gas_used"] for r in seal_rcpts[-10:]))
        print("seal baseline:", out["seal_all_validators"], flush=True)

        def node_handle(i, timeout=30):
            return Web3ChainBackend(KavachChain(net.rpc(i), CHAIN_ID, relayer_key, addresses, timeout, 0))

        def cross_node_view():
            n_seals = len(c.audit.seals())
            asset_id = env.id_base + 1
            views = []
            for i in net.running():
                h = node_handle(i)
                views.append((tuple(h.seal_root(k) for k in range(1, n_seals + 1)), h.asset_head(asset_id),
                              h.nft_owner(asset_id)))
            return len(set(views)) == 1, len(views)

        net.wait_for_blocks(2)
        same, n_nodes = cross_node_view()
        out["all_validators_agree"] = {"nodes_compared": n_nodes, "identical_state": same,
                                       "seals_compared": len(c.audit.seals())}
        p = c.audit.membership_proof(3)
        out["membership_proof_verified_on_every_validator"] = all(
            node_handle(i).verify_membership(p["seal_index"], p["event_hash"], p["proof"]) for i in net.running())

        faults = {}
        # ── fault 1: one of four validators stopped ──────────────────
        net.stop(3)
        time.sleep(2)
        faults["one_of_four_stopped"] = dict(seal_batches(env, 5, 100, "f1"), running=len(net.running()),
                                             outcome="sealing continues")
        print("fault 1:", faults["one_of_four_stopped"], flush=True)

        # ── fault 2: two of four stopped (no quorum) ─────────────────
        net.stop(2)
        stalled = net.stalled(0, seconds=4 * block_period + 6)
        for j in range(50):
            c.audit.append(actor_did="did:kavach:load", action="asset_read", decision="ALLOW", resource=f"f2-{j}")
        pending_events = len(c.audit.unsealed_events())
        seals_before, txs_before = len(c.audit.seals()), len(chain.r.receipts)
        chain.r.receipt_timeout = 10
        t0 = time.time()
        try:
            c.seal_audit()
            seal_error = None
        except Exception as e:  # no receipt: the transaction waits in the pool
            seal_error = type(e).__name__
        chain.r.receipt_timeout = 90
        asset_id = env.id_base + 1
        faults["two_of_four_stopped"] = {
            "running": len(net.running()),
            "block_production_stalled": stalled,
            "seal_attempt": seal_error or "confirmed",
            "seal_attempt_wait_s": round(time.time() - t0, 1),
            "local_seals_unchanged": len(c.audit.seals()) == seals_before,
            "events_still_unsealed": len(c.audit.unsealed_events()) == pending_events,
            "reads_still_verify": bool(c.assets.verify(asset_id)["integrity_ok"]),
            "membership_still_verifies": bool(chain.verify_membership(p["seal_index"], p["event_hash"], p["proof"])),
        }
        print("fault 2:", faults["two_of_four_stopped"], flush=True)

        # ── recovery: validators restarted ───────────────────────────
        t0 = time.time()
        net.start(2)
        net.start(3)
        net.wait_for_blocks(1, timeout=600)
        resume_s = round(time.time() - t0, 1)
        net.wait_for_blocks(4, timeout=120)                  # let the queued transaction confirm
        c.audit.append(actor_did="did:kavach:load", action="asset_read", decision="ALLOW", resource="late")
        rec = c.seal_audit()
        faults["validators_restarted"] = {
            "blocks_resumed_after_s": resume_s,
            "pending_seal_confirmed": chain.seal_root(rec.index) == (rec.merkle_root, rec.event_count),
            "sealed_the_same_batch": rec.event_count == pending_events,
            "adopted_delayed_transaction": len(chain.r.receipts) == txs_before,
            "log_reconciles_with_anchors": c.audit.verify_seals(chain.seal_root) == (True, 0),
        }
        rec2 = c.seal_audit()
        faults["validators_restarted"]["next_batch_sealed"] = rec2 is not None and rec2.event_count == 1
        print("recovery:", faults["validators_restarted"], flush=True)

        # ── fault 3: the service's own RPC node stopped ──────────────
        net.stop(0)
        time.sleep(1)
        try:
            c.assets.verify(asset_id)
            answer = "answered"
        except Exception as e:
            answer = f"failed ({type(e).__name__})"
        alt = node_handle(1, timeout=90)
        c.chain = c.assets.chain = alt                       # fail over to another validator's RPC
        c.audit.append(actor_did="did:kavach:load", action="asset_read", decision="ALLOW", resource="failover")
        rec3 = c.seal_audit()
        faults["service_rpc_node_stopped"] = {
            "running": len(net.running()),
            "request_through_dead_node": answer,
            "verify_after_failover": bool(c.assets.verify(asset_id)["integrity_ok"]),
            "seal_after_failover": alt.seal_root(rec3.index) == (rec3.merkle_root, 1),
            "log_reconciles_with_anchors": c.audit.verify_seals(alt.seal_root) == (True, 0),
        }
        net.start(0)
        net.wait_for_blocks(3, node=1)
        deadline = time.time() + 180
        while time.time() < deadline:                        # wait for the restarted node to catch up
            try:
                if net.height(0) >= net.height(1) - 1:
                    break
            except Exception:
                pass
            time.sleep(1)
        same, n_nodes = cross_node_view()
        faults["service_rpc_node_stopped"]["state_identical_after_rejoin"] = {"nodes_compared": n_nodes,
                                                                             "identical_state": same}
        print("fault 3:", faults["service_rpc_node_stopped"], flush=True)
        out["faults"] = faults
        out["final_block_height"] = net.height(1)
        out["anchored_seals"] = len(c.audit.seals())
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-anvil", action="store_true")
    ap.add_argument("--skip-besu", action="store_true")
    ap.add_argument("--block-period", type=int, default=1)
    a = ap.parse_args()
    if not artifacts_built():
        raise SystemExit("contract artifacts missing: run `forge build` in contracts/")

    t0 = time.time()
    mirror = run_scenario(mirror_env())
    out = {"mirror": {"steps": len(mirror.steps), "accepted": sum(o == "ok" for _, o in mirror.steps),
                      "refused": sum(o == "refused" for _, o in mirror.steps), "state_checks": mirror.checks}}
    print("mirror:", out["mirror"], flush=True)

    if not a.skip_anvil and anvil_binary():
        out["anvil"] = run_anvil(mirror.steps)
        print("anvil:", {k: v for k, v in out["anvil"].items() if k not in ("gas_by_call", "deploy_gas", "refusal_reasons")},
              flush=True)
    besu = find_besu()
    if not a.skip_besu and besu:
        out["besu_qbft"] = run_besu(mirror.steps, besu, a.block_period)
    out["elapsed_s"] = round(time.time() - t0, 1)
    Path("results").mkdir(exist_ok=True)
    json.dump(out, open("results/e2e_results.json", "w"), indent=1)
    print("wrote results/e2e_results.json in", out["elapsed_s"], "s")


if __name__ == "__main__":
    main()
