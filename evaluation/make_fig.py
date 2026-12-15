import json, sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
d = json.load(open(sys.argv[1]))
c = d["pr_curves"]; s = d["summary"]
plt.rcParams.update({"font.family": "serif", "font.size": 8, "pdf.fonttype": 42,
                     "axes.spines.top": False, "axes.spines.right": False})
fig, ax = plt.subplots(figsize=(3.4, 2.7))
spec = [("Hybrid", "Hybrid NETRA", "#257de0", "-"), ("IsolationForest", "Isolation Forest", "#f47230", "--"),
        ("IdentityBaseline", "Identity baseline", "#00b894", "-."), ("Rules", "Rules", "#f2a600", ":")]
for key, label, col, ls in spec:
    r = c[key]["recall"]; p = c[key]["precision_mean"]; sd = c[key]["precision_std"]
    ax.fill_between(r, [a - b for a, b in zip(p, sd)], [min(1, a + b) for a, b in zip(p, sd)], color=col, alpha=0.12, lw=0)
    ax.plot(r, p, ls, color=col, lw=1.6, label=f"{label} (AP {s[key]['pr_auc']['mean']:.2f})")
ax.axhline(0.02, color="#888", lw=0.6); ax.text(0.30, 0.035, "prevalence 2%", ha="right", fontsize=6.5, color="#555")
ax.set_xlim(0, 1); ax.set_ylim(0, 1.02); ax.set_xlabel("Recall"); ax.set_ylabel("Precision")
ax.grid(color="#ddd", lw=0.4); ax.set_axisbelow(True)
ax.legend(frameon=False, fontsize=6.8, loc="lower center", bbox_to_anchor=(0.46, 1.0), ncol=2, handlelength=2.6, columnspacing=1.2)
fig.tight_layout(pad=0.3); fig.savefig("fig_pr.pdf"); fig.savefig("fig_pr.png", dpi=200)
