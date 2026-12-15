"""Check that the numbers quoted in the paper match the result files.

    python check_paper_numbers.py ../paper/kavach.tex
"""
import json
import re
import sys

tex = open(sys.argv[1] if len(sys.argv) > 1 else "../paper/kavach.tex").read()
flat = re.sub(r"\s+", " ", tex.replace("{,}", ",").replace("\\,", " ").replace("\\%", "%").replace("\\textmu ", "µ"))
R = lambda f: json.load(open(f"results/{f}"))
bad = []


def need(what, *strings):
    for s in strings:
        if s not in flat:
            bad.append(f"{what}: expected to find {s!r}")


c = lambda n: f"{n:,}"


def half_up(x, places="0.01"):
    from decimal import ROUND_HALF_UP, Decimal

    return str(Decimal(str(x)).quantize(Decimal(places), rounding=ROUND_HALF_UP))

# RQ1
k = R("kap_property_results.json")
need("kap", c(k["decisions_checked"]), c(k["cases_policy_permitted"]),
     c(k["mutation_violation_counts"]["policy_stage_skipped"]["P1"]),
     c(k["mutation_violation_counts"]["hard_gates_skipped"]["P1"]),
     f'counted {k["mutation_violation_counts"]["table_row_relaxed_at_critical"]["P3"]} monotonicity')
assert all(v == 0 for v in k["violations"].values())

# RQ3
n = R("netra_v2_results.json")["summary"]
for name in ("Rules", "IsolationForest", "IdentityBaseline", "Hybrid"):
    m = n[name]
    need(f"netra {name}", f'{m["pr_auc"]["mean"]:.3f} \\pm {m["pr_auc"]["std"]:.3f}',
         f'{m["roc_auc"]["mean"]:.3f} \\pm {m["roc_auc"]["std"]:.3f}')

# RQ4 off-chain
p = R("perf_results.json")
ms = lambda x: x * 1e3


def f3(x):
    return f"{x:.2f}" if x < 10 else (f"{x:.1f}" if x < 100 else f"{x:.0f}")


for size in ("1MiB", "4MiB", "16MiB", "64MiB"):
    q = p["qil"][size]
    row = (f'{size[:-3]} MiB & {f3(ms(q["aes_gcm_decrypt_s"]["median"]))} & {f3(ms(q["h1_s"]["median"]))} & '
           f'{f3(ms(q["manifest_h2_s"]["median"]))} & {f3(ms(q["verify_ladder_s"]["median"]))} '
           f'({f3(ms(q["verify_ladder_s"]["p95"]))})')
    need(f"perf {size}", row)
us = lambda key: p["qil"][key]["median"] * 1e6
need("perf small ops", f'takes {us("h3_anchor_s"):.0f} µs', f'event {us("audit_append_s"):.1f} µs',
     f'chain {us("audit_verify_chain_10k_events_s") / 1e3:.0f} ms', f'batch {us("merkle_root_500_s") / 1e3:.1f} ms',
     f'batch {us("merkle_proof_verify_500_s"):.0f} µs',
     f'takes {p["kap"]["decide_allow_path_s"]["median"] * 1e6:.1f} µs',
     f'and {p["kap"]["decide_policy_deny_path_s"]["median"] * 1e6:.1f} µs',
     f'takes {p["netra"]["fit_s"]["median"]:.1f} s',
     f'takes {p["netra"]["score_single_window_s"]["median"] * 1e3:.1f} ms (p95 {p["netra"]["score_single_window_s"]["p95"] * 1e3:.0f} ms)',
     f'cost is {p["netra"]["score_batch_per_window_s"]["median"] * 1e6:.0f} µs')

# RQ4 gas and RQ5
e = R("e2e_results.json")
b = e["besu_qbft"]; s = b["scenario"]
gas = {}
for t in s["transactions"]:
    gas.setdefault(t["call"], []).append(t["gas_used"])
med = lambda v: sorted(v)[len(v) // 2]
need("gas", c(med(gas["registerIdentity"])), f'{c(gas["activate"][0])} / {c(gas["suspend"][0])}', c(gas["addWallet"][0]),
     c(gas["initiateRecovery"][0]), c(gas["executeRecovery"][0]), c(med(gas["registerAsset"])), c(gas["addVersion"][0]),
     c(gas["lockAsset"][0]), c(gas["transferFrom (holder)"][0]), c(min(gas["executeDualControlTransfer"])),
     f'{c(gas["scheduleS4Transfer"][0])} / {c(max(gas["executeDualControlTransfer"]))}', c(b["seal_gas_500_events"]),
     f'{round(min(gas["mint"]) / 1e3)}k / {round(med(gas["mint"]) / 1e3)}k / {round(max(gas["mint"]) / 1e3)}k',
     f'{sum(v for k_, v in b["deploy_gas"].items() if k_.startswith("deploy")) / 1e6:.1f}M gas',
     f'about {round((min(gas["executeDualControlTransfer"]) - gas["transferFrom (holder)"][0]) / 1e3)}k gas more',
     f'about {round(b["seal_gas_500_events"] / 500, -1):.0f} gas per event',
     f'about {round(30e6 / med(gas["registerAsset"]), -1):.0f} asset registrations',
     f'about {int(30e6 // b["seal_gas_500_events"])} seals')
m = e["mirror"]
need("scenario", f'all {m["steps"]} shared steps ({m["accepted"]} accepted, {m["refused"]} refused)',
     f'{m["state_checks"]} assertions', f'All {s["authority_steps"]} authority steps', f'One {s["steps"]}-step scenario',
     f'Over the {s["tx_confirmation"]["n"]} confirmed transactions',
     f'{s["tx_confirmation"]["median_s"]:.2f} s (p95 {half_up(s["tx_confirmation"]["p95_s"])} s)')
assert s["agrees_with_mirror"] and e["anvil"]["agrees_with_mirror"] and s["authority_steps_refused"] == s["authority_steps"]
f = b["faults"]; a4 = b["seal_all_validators"]; a3 = f["one_of_four_stopped"]
need("faults", f'{a4["batches"]} seals of {a4["events_per_batch"]} events: median {a4["median_s"]:.2f} s, maximum {a4["max_s"]:.2f} s',
     f'{a3["batches"]} seals: median {a3["median_s"]:.2f} s, maximum {a3["max_s"]:.2f} s',
     f'timed out after {f["two_of_four_stopped"]["seal_attempt_wait_s"]:.0f} s',
     f'resumed after {f["validators_restarted"]["blocks_resumed_after_s"]:.0f} s')
assert f["two_of_four_stopped"]["block_production_stalled"] and f["two_of_four_stopped"]["reads_still_verify"]
assert all(v is True for k_, v in f["validators_restarted"].items() if k_ != "blocks_resumed_after_s")
assert b["all_validators_agree"]["identical_state"] and b["membership_proof_verified_on_every_validator"]

print("\n".join(bad) if bad else "all checked numbers match the result files")
sys.exit(1 if bad else 0)
