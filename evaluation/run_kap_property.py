"""Randomised property test of the KAP decision engine (deployed code, unmodified).

For every random request we sweep the advisory risk score over 0..100 and check,
against an independently written policy oracle:
  P1 (I1)  ALLOW or STEP_UP is returned only if the policy oracle permits the request;
  P2 (I2)  if the oracle denies, the decision is BLOCK at every risk value;
  P3       restrictiveness is monotone non-decreasing in risk (ALLOW < STEP_UP < BLOCK);
  P4       the dual-control obligation never depends on the risk value.
Seeded mutations of the decision table confirm that the harness can fail.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np

import _paths  # noqa: F401,E402  (adds backend/ to sys.path)
import app.policy.kap as kap  # noqa: E402
from app.policy.kap import (Context, Decision, Identity, KAPEngine, OpClass, Resource,  # noqa: E402
                            RiskResult)

RANK = {Decision.ALLOW: 0, Decision.STEP_UP: 1, Decision.DELAY: 1, Decision.QUARANTINE: 2, Decision.BLOCK: 2}
ROLES = ["engineer", "analyst", "admin", "auditor"]
STATUSES = ["ACTIVE", "ACTIVE", "ACTIVE", "SUSPENDED", "REVOKED", "PROVISIONED", "LOCKED"]
NOW = 1_800_000_000.0


class FixedRisk:
    def __init__(self): self.value = 0
    def score(self, identity, action, resource, context):
        return RiskResult(score=self.value)


def oracle_permits(i: Identity, r: Resource | None, c: Context) -> bool:
    """Policy predicate written from the paper's specification, not from kap.py."""
    if i.is_canary or not c.session_valid or i.status != "ACTIVE":
        return False
    if i.contractor_expiry is not None and i.contractor_expiry < c.now:
        return False
    if r is None:
        return True
    if r.locked or r.sensitivity > i.clearance:
        return False
    if r.required_roles:
        ok = False
        for g in i.roles:
            scope_ok = g["sbu"] == r.sbu and g["project"] in (None, 0, r.project)
            ok = ok or (g["role"] in r.required_roles and scope_ok)
        return ok
    return True


def random_case(rng):
    roles = [{"role": ROLES[rng.integers(4)], "sbu": int(rng.integers(1, 4)),
              "project": [None, 0, 10, 11][rng.integers(4)]} for _ in range(rng.integers(0, 4))]
    ident = Identity(did="0x" + "%040x" % int(rng.integers(1, 2**62)), status=STATUSES[rng.integers(len(STATUSES))],
                     roles=roles, is_canary=bool(rng.random() < 0.03),
                     contractor_expiry=[None, NOW - 3600, NOW + 3600][rng.integers(3)],
                     clearance=int(rng.integers(1, 6)))
    res = None if rng.random() < 0.05 else Resource(
        resource_id=str(int(rng.integers(1, 10**6))), sbu=int(rng.integers(1, 4)),
        project=[10, 11][rng.integers(2)], sensitivity=int(rng.integers(1, 6)),
        locked=bool(rng.random() < 0.1),
        required_roles=[ROLES[k] for k in rng.choice(4, size=rng.integers(0, 3), replace=False)])
    ctx = Context(session_valid=bool(rng.random() < 0.92), now=NOW)
    op = list(OpClass)[rng.integers(4)]
    boost = int(rng.choice([0, 0, 0, 10, 40]))
    if rng.random() < 0.5:   # half of the cases are made policy-conformant so that both branches are exercised
        ident.status, ident.is_canary, ident.contractor_expiry, ident.clearance = "ACTIVE", False, None, 5
        ctx.session_valid = True
        if res is not None:
            res.locked = False
            if res.required_roles:
                ident.roles.append({"role": res.required_roles[0], "sbu": res.sbu, "project": res.project})
    return ident, res, ctx, op, boost


def check(n_cases: int, seed: int):
    rng = np.random.default_rng(seed)
    risk = FixedRisk(); eng = KAPEngine(risk)
    v = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    decisions = 0; permitted = 0
    for _ in range(n_cases):
        ident, res, ctx, op, boost = random_case(rng)
        permit = oracle_permits(ident, res, ctx)
        permitted += permit
        prev_rank, dual0 = -1, None
        for r in range(0, 101):
            risk.value = r
            d = eng.decide(ident, "act", op, res, ctx, tripwire_boost=boost)
            decisions += 1
            if d.decision in (Decision.ALLOW, Decision.STEP_UP) and not permit: v["P1"] += 1
            if not permit and d.decision != Decision.BLOCK: v["P2"] += 1
            if RANK[d.decision] < prev_rank: v["P3"] += 1
            prev_rank = RANK[d.decision]
            if permit:
                if dual0 is None: dual0 = d.requires_dual_control
                elif d.requires_dual_control != dual0: v["P4"] += 1
    return v, decisions, permitted


def main():
    t0 = time.perf_counter()
    v, decisions, permitted = check(20_000, seed=7)
    elapsed = time.perf_counter() - t0
    # seeded mutations: the harness must report violations for each
    muts = {}
    orig = dict(kap.DECISION_TABLE)
    kap.DECISION_TABLE[(OpClass.READ, kap.Band.CRITICAL)] = Decision.ALLOW        # risk lowers restrictiveness
    muts["table_row_relaxed_at_critical"] = check(2000, 1)[0]
    kap.DECISION_TABLE.clear(); kap.DECISION_TABLE.update(orig)
    s1 = KAPEngine._stage1
    KAPEngine._stage1 = lambda self, i, a, r: []                                   # policy stage skipped
    muts["policy_stage_skipped"] = check(2000, 1)[0]
    KAPEngine._stage1 = s1
    s0 = KAPEngine._stage0
    KAPEngine._stage0 = lambda self, i, c: []                                      # hard gates skipped
    muts["hard_gates_skipped"] = check(2000, 1)[0]
    KAPEngine._stage0 = s0
    out = {"cases": 20_000, "risk_values_per_case": 101, "decisions_checked": decisions,
           "cases_policy_permitted": int(permitted), "violations": v,
           "elapsed_s": round(elapsed, 2), "mutations_detected": {k: sum(x.values()) > 0 for k, x in muts.items()},
           "mutation_violation_counts": muts}
    json.dump(out, open("results/kap_property_results.json", "w"), indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
