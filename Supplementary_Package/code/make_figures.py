"""Builds tables (CSV) and figures (PNG, 300 dpi) from ../results/*.json."""
import json, os
import numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

R = "../results"; F = "../figures"; os.makedirs(F, exist_ok=True)
runs = json.load(open(f"{R}/main_runs.json"))
names = {"none": "No control", "static_rbac": "Static RBAC", "rule_filter": "Pattern filter", "task_lp": "Task least-privilege",
         "zt_static": "Zero trust (static)", "zt_agent": "ZT-AGENT (proposed)"}
rows = []
for m in runs[0]:
    g = lambda k: [r[m][k] for r in runs]
    rows.append(dict(Method=names[m], ASR_mean=np.mean(g("ASR")), ASR_sd=np.std(g("ASR")),
                     BTCR_mean=np.mean(g("BTCR")), BTCR_sd=np.std(g("BTCR")),
                     StepUp_rate=np.mean(g("step_up_rate")), Latency_ms=np.mean(g("lat_ms_mean")),
                     Latency_p99_ms=np.mean(g("lat_ms_p99")),
                     Tamper_detect=runs[0][m]["tamper_detect"]))
t1 = pd.DataFrame(rows); t1.to_csv(f"{R}/table_main.csv", index=False)
atk = sorted(runs[0]["zt_agent"]["per_attack"])
t2 = pd.DataFrame({names[m]: [np.mean([r[m]["per_attack"][a] for r in runs]) for a in atk] for m in runs[0]}, index=atk)
t2.to_csv(f"{R}/table_per_attack.csv")
pd.DataFrame(json.load(open(f"{R}/tau_sweep.json"))).to_csv(f"{R}/table_tau.csv", index=False)
pd.DataFrame(json.load(open(f"{R}/ablation.json"))).to_csv(f"{R}/table_ablation.csv", index=False)

plt.rcParams.update({"font.size": 9, "font.family": "serif"})
fig, ax = plt.subplots(figsize=(6.5, 3))
x = np.arange(len(atk)); w = 0.14
for i, m in enumerate(runs[0]):
    ax.bar(x + (i - 2.5) * w, t2[names[m]], w, label=names[m])
ax.set_xticks(x); ax.set_xticklabels([a.replace("_", "\n") for a in atk], fontsize=7)
ax.set_ylabel("Attack success rate"); ax.legend(fontsize=7, ncol=3, loc="upper center", bbox_to_anchor=(0.5, 1.25))
fig.tight_layout(); fig.savefig(f"{F}/fig2_per_attack.png", dpi=300)

tau = pd.read_csv(f"{R}/table_tau.csv")
fig, ax = plt.subplots(figsize=(3.4, 2.6))
ax.plot(tau.tau, tau.ASR, "o-", label="ASR"); ax.plot(tau.tau, 1 - tau.BTCR, "s--", label="Benign loss (1-BTCR)")
ax.set_xlabel("Risk threshold τ"); ax.set_ylabel("Rate"); ax.legend(fontsize=7)
fig.tight_layout(); fig.savefig(f"{F}/fig3_tau_sweep.png", dpi=300)

# architecture diagram
fig, ax = plt.subplots(figsize=(6.5, 2.8)); ax.axis("off")
boxes = [(0.02, 0.55, "Agent\n(LLM planner)"), (0.22, 0.55, "Identity &\ncapability token"),
         (0.42, 0.55, "Policy decision\n(ABAC,\ndeny by default)"), (0.62, 0.55, "Risk scorer\n(taint, seq., priv.)"),
         (0.82, 0.55, "Tool / data\nresource"), (0.42, 0.08, "Human step-up\napproval"),
         (0.62, 0.08, "Hash-chained\naudit ledger")]
for x0, y0, t in boxes:
    ax.add_patch(plt.Rectangle((x0, y0), 0.16, 0.3, fill=False, lw=1)); ax.text(x0 + 0.08, y0 + 0.15, t, ha="center", va="center", fontsize=6)
for a, b in [(0.18, 0.22), (0.38, 0.42), (0.58, 0.62), (0.78, 0.82)]:
    ax.annotate("", xy=(b, 0.7), xytext=(a, 0.7), arrowprops=dict(arrowstyle="->"))
ax.annotate("", xy=(0.5, 0.38), xytext=(0.7, 0.55), arrowprops=dict(arrowstyle="->"))
ax.annotate("", xy=(0.7, 0.38), xytext=(0.7, 0.55), arrowprops=dict(arrowstyle="->"))
ax.text(0.5, 0.97, "Policy enforcement point: every tool call is authenticated, authorised and logged", ha="center", fontsize=8)
fig.savefig(f"{F}/fig1_architecture.png", dpi=300, bbox_inches="tight")
print(t1.round(4).to_string()); print(t2.round(3).to_string())

rv = json.load(open(f"{R}/revision_experiments.json"))
fig, ax = plt.subplots(1, 2, figsize=(6.5, 2.6))
e2 = rv["E2_taint_fn"]
ax[0].plot([e["fn"] for e in e2], [e["zt_agent"]["ASR"] for e in e2], "o-", label="ZT-AGENT")
ax[0].plot([e["fn"] for e in e2], [e["task_lp"]["ASR"] for e in e2], "s--", label="Task least-privilege")
ax[0].set_xlabel("Provenance false-negative rate"); ax[0].set_ylabel("ASR"); ax[0].legend(fontsize=7)
e3 = rv["E3_approver"]
ax[1].plot([e["recall"] for e in e3], [e["ASR"] for e in e3], "o-"); ax[1].set_xlabel("Approver recall"); ax[1].set_ylabel("ASR (ZT-AGENT)")
fig.tight_layout(); fig.savefig(f"{F}/fig4_sensitivity.png", dpi=300)
