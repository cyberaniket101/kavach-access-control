"""NETRA evaluation: rules vs Isolation Forest vs per-identity baseline vs hybrid.

Protocol: fit on the training period, choose operating thresholds on the
validation period, report on the held-out test period. Repeated over seeds;
each seed draws a new population, new events and a new forest.
"""
from __future__ import annotations

import json
import sys
import time

import numpy as np
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score

from netra_v2 import Netra
from sim import FEATURES, SCENARIOS, make_dataset

SEEDS = list(range(10))
SYSTEMS = ["Rules", "IsolationForest", "IdentityBaseline", "Hybrid"]
KAP_HIGH = 65.0


def best_f1_threshold(y, s):
    p, r, t = precision_recall_curve(y, s)
    f1 = 2 * p[:-1] * r[:-1] / np.maximum(p[:-1] + r[:-1], 1e-12)
    return float(t[int(np.argmax(f1))])


def at_threshold(y, s, thr, scen):
    pred = s >= thr
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    fn = int((~pred & (y == 1)).sum()); tn = int((~pred & (y == 0)).sum())
    prec = tp / max(tp + fp, 1); rec = tp / max(tp + fn, 1)
    out = {"threshold": thr, "precision": prec, "recall": rec,
           "f1": 2 * prec * rec / max(prec + rec, 1e-12), "fpr": fp / max(fp + tn, 1),
           "tp": tp, "fp": fp, "fn": fn, "tn": tn}
    out["recall_by_scenario"] = {SCENARIOS[k]: float(pred[scen == k].mean()) for k in range(len(SCENARIOS))}
    return out


def run_seed(seed, contamination=0.0, weights=None):
    d = make_dataset(seed, train_contamination=contamination)
    n_users = d.pop.n
    model = Netra(seed=seed).fit(d.Xtr, d.utr, n_users)
    va = dict(zip(["IsolationForest", "IdentityBaseline", "Rules"], model.components(d.Xva, d.uva)))
    t0 = time.perf_counter()
    te = dict(zip(["IsolationForest", "IdentityBaseline", "Rules"], model.components(d.Xte, d.ute)))
    score_us = (time.perf_counter() - t0) / len(d.Xte) * 1e6
    w = weights or (0.50, 0.35, 0.15)
    va["Hybrid"] = Netra.hybrid(va["IsolationForest"], va["IdentityBaseline"], va["Rules"], w)
    te["Hybrid"] = Netra.hybrid(te["IsolationForest"], te["IdentityBaseline"], te["Rules"], w)
    res = {"seed": seed, "n_train": int(len(d.Xtr)), "n_val": int(len(d.Xva)),
           "n_test": int(len(d.Xte)), "test_attacks": int(d.yte.sum()),
           "batch_score_us_per_window": score_us, "systems": {}}
    for name in SYSTEMS:
        sv, st = va[name], te[name]
        thr_f1 = best_f1_threshold(d.yva, sv)
        thr_fpr = float(np.quantile(sv[d.yva == 0], 0.99))          # 1% validation FPR budget
        r = {"pr_auc": float(average_precision_score(d.yte, st)),
             "roc_auc": float(roc_auc_score(d.yte, st)),
             "val_f1_threshold": at_threshold(d.yte, st, thr_f1, d.ste),
             "val_fpr1_threshold": at_threshold(d.yte, st, np.nextafter(thr_fpr, np.inf), d.ste)}
        if name == "Hybrid":
            r["kap_high_band_65"] = at_threshold(d.yte, st, KAP_HIGH, d.ste)
        res["systems"][name] = r
    res["_curves"] = {n: te[n] for n in SYSTEMS}
    res["_y"] = d.yte
    res["_va"] = (va, d.yva)
    return res


def agg(vals):
    v = np.asarray(vals, float)
    return {"mean": float(v.mean()), "std": float(v.std(ddof=1)), "min": float(v.min()), "max": float(v.max())}


def summarise(runs):
    out = {}
    for name in SYSTEMS:
        s = {"pr_auc": agg([r["systems"][name]["pr_auc"] for r in runs]),
             "roc_auc": agg([r["systems"][name]["roc_auc"] for r in runs])}
        for op in ["val_f1_threshold", "val_fpr1_threshold"] + (["kap_high_band_65"] if name == "Hybrid" else []):
            s[op] = {k: agg([r["systems"][name][op][k] for r in runs]) for k in ["precision", "recall", "f1", "fpr", "threshold"]}
            s[op]["recall_by_scenario"] = {sc: agg([r["systems"][name][op]["recall_by_scenario"][sc] for r in runs]) for sc in SCENARIOS}
        out[name] = s
    return out


def main():
    runs = [run_seed(s) for s in SEEDS]
    summary = summarise(runs)
    # paired comparison on PR-AUC
    h = np.array([r["systems"]["Hybrid"]["pr_auc"] for r in runs])
    paired = {n: {"hybrid_wins": int((h > np.array([r["systems"][n]["pr_auc"] for r in runs])).sum()),
                  "mean_diff": float((h - np.array([r["systems"][n]["pr_auc"] for r in runs])).mean())}
              for n in SYSTEMS if n != "Hybrid"}
    # weight sensitivity: weights chosen on validation PR-AUC over a coarse simplex grid
    grid = [(a / 10, b / 10, (10 - a - b) / 10) for a in range(11) for b in range(11 - a)]
    tuned, chosen = [], []
    for r in runs:
        va, yva = r["_va"]
        best = max(grid, key=lambda w: average_precision_score(
            yva, Netra.hybrid(va["IsolationForest"], va["IdentityBaseline"], va["Rules"], w)))
        c = r["_curves"]
        tuned.append(float(average_precision_score(
            r["_y"], Netra.hybrid(c["IsolationForest"], c["IdentityBaseline"], c["Rules"], best))))
        chosen.append(best)
    # contaminated-training robustness (1% unlabelled attacks in the training period)
    cont = summarise([run_seed(s, contamination=0.01) for s in SEEDS])
    # pooled PR curves for the figure (interpolated on a common recall grid, averaged over seeds)
    grid_r = np.linspace(0, 1, 101)
    curves = {}
    for name in SYSTEMS:
        ps = []
        for r in runs:
            p, rc, _ = precision_recall_curve(r["_y"], r["_curves"][name])
            ps.append(np.interp(grid_r, rc[::-1], p[::-1]))
        curves[name] = {"recall": grid_r.tolist(), "precision_mean": np.mean(ps, 0).tolist(),
                        "precision_std": np.std(ps, 0, ddof=1).tolist()}
    for r in runs:
        for k in ["_curves", "_y", "_va"]:
            r.pop(k)
    out = {"protocol": {"seeds": SEEDS, "features": FEATURES, "n_features": len(FEATURES),
                        "users": 400, "train_windows_per_user": 60, "val_windows_per_user": 20,
                        "test_windows_per_user": 25, "attack_prevalence": 0.02,
                        "weights": [0.50, 0.35, 0.15], "forest_trees": 200},
           "summary": summary, "paired_pr_auc_vs_hybrid": paired,
           "validation_tuned_weights": {"test_pr_auc": agg(tuned), "chosen": chosen},
           "contaminated_training_1pct": cont, "per_seed": runs, "pr_curves": curves}
    json.dump(out, open("results/netra_v2_results.json", "w"), indent=1)
    for name in SYSTEMS:
        s = summary[name]; o = s["val_f1_threshold"]; q = s["val_fpr1_threshold"]
        print(f"{name:17s} PR-AUC {s['pr_auc']['mean']:.3f}±{s['pr_auc']['std']:.3f}  ROC {s['roc_auc']['mean']:.3f}"
              f"  | F1* {o['f1']['mean']:.3f} P {o['precision']['mean']:.3f} R {o['recall']['mean']:.3f} FPR {o['fpr']['mean']:.4f}"
              f"  | R@1%FPR {q['recall']['mean']:.3f}±{q['recall']['std']:.3f}")
    print("paired:", paired)
    print("tuned weights test PR-AUC:", agg(tuned), chosen)
    k = summary["Hybrid"]["kap_high_band_65"]
    print("Hybrid at KAP HIGH (65): P %.3f R %.3f FPR %.4f" % (k["precision"]["mean"], k["recall"]["mean"], k["fpr"]["mean"]))
    for name in SYSTEMS:
        print(name, {k[:1]: round(v["mean"], 2) for k, v in summary[name]["val_fpr1_threshold"]["recall_by_scenario"].items()})
    print("contaminated:", {n: round(cont[n]["pr_auc"]["mean"], 3) for n in SYSTEMS})


if __name__ == "__main__":
    sys.exit(main())
