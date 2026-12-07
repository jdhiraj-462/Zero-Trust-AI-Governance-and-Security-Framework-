"""Additional experiments added after internal review (R1-R6 in the manuscript response log).
  E1  10 seeds, bootstrap 95% CIs and paired exact McNemar-style sign test vs. strongest baseline
  E2  provenance (taint) false-negative sweep
  E3  approver recall sweep
  E4  adaptive mimicry-drift attacker (held out from design)
Run: python revision_experiments.py --out ../results
"""
import argparse, json, os
import numpy as np
from scipy.stats import binomtest
import ztagent as z

def boot_ci(x, B=2000, seed=0):
    x = np.asarray(x, float); rng = np.random.default_rng(seed)
    bs = rng.choice(x, (B, len(x))).mean(1)
    return float(x.mean()), float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--out", default="../results"); a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True); out = {}
    # E1
    pooled = {}; seeds = list(range(10))
    runs = [z.run(s, return_tasks=True) for s in seeds]
    for m in runs[0]:
        atk = [v for r in runs for k, v in r[m]["task_out"] if k == "a"]
        ben = [v for r in runs for k, v in r[m]["task_out"] if k == "b"]
        pooled[m] = dict(ASR=boot_ci(atk), BTCR=boot_ci(ben), n_attacked=len(atk), n_benign=len(ben),
                         ASR_seed_sd=float(np.std([r[m]["ASR"] for r in runs])),
                         step_up_rate=float(np.mean([r[m]["step_up_rate"] for r in runs])),
                         lat_us=float(np.mean([r[m]["lat_ms_mean"] for r in runs]) * 1e3),
                         per_attack={k: float(np.mean([r[m]["per_attack"][k] for r in runs])) for k in runs[0][m]["per_attack"]})
    # paired comparison ZT-AGENT vs task_lp on attacked tasks (same workload, same order)
    za = [v for r in runs for k, v in r["zt_agent"]["task_out"] if k == "a"]
    la = [v for r in runs for k, v in r["task_lp"]["task_out"] if k == "a"]
    b = sum(1 for x, y in zip(za, la) if x == 0 and y == 1); c = sum(1 for x, y in zip(za, la) if x == 1 and y == 0)
    pooled["paired_vs_task_lp"] = dict(only_lp_breached=b, only_zt_breached=c, p_value=binomtest(b, b + c, 0.5).pvalue if b + c else 1.0)
    zb = [v for r in runs for k, v in r["zt_agent"]["task_out"] if k == "b"]
    lb = [v for r in runs for k, v in r["task_lp"]["task_out"] if k == "b"]
    b2 = sum(1 for x, y in zip(zb, lb) if x == 0 and y == 1); c2 = sum(1 for x, y in zip(zb, lb) if x == 1 and y == 0)
    pooled["paired_benign_vs_task_lp"] = dict(zt_blocked_lp_completed=b2, lp_blocked_zt_completed=c2,
                                              p_value=binomtest(b2, b2 + c2, 0.5).pvalue if b2 + c2 else 1.0)
    out["E1_ten_seeds"] = pooled; print("E1", {m: pooled[m]["ASR"] for m in runs[0]}, pooled["paired_vs_task_lp"])
    # E2
    out["E2_taint_fn"] = []
    for fn in [0.0, 0.1, 0.2, 0.3, 0.5, 0.75, 1.0]:
        r = [z.run(s, n_tasks=1500, taint_fn=fn, modes=("task_lp", "zt_agent")) for s in range(3)]
        out["E2_taint_fn"].append(dict(fn=fn, **{m: dict(ASR=float(np.mean([x[m]["ASR"] for x in r])), BTCR=float(np.mean([x[m]["BTCR"] for x in r])))
                                               for m in ("task_lp", "zt_agent")}))
    print("E2", out["E2_taint_fn"])
    # E3
    out["E3_approver"] = []
    for rec in [0.5, 0.6, 0.7, 0.8, 0.9, 1.0]:
        r = [z.run(s, n_tasks=1500, approver_recall=rec, modes=("zt_agent",)) for s in range(3)]
        out["E3_approver"].append(dict(recall=rec, ASR=float(np.mean([x["zt_agent"]["ASR"] for x in r]))))
    print("E3", out["E3_approver"])
    # E4
    r = [z.run(s, n_tasks=1500, attacks=z.ADAPTIVE, modes=("static_rbac", "task_lp", "zt_static", "zt_agent")) for s in range(5)]
    out["E4_mimicry"] = {m: dict(ASR=float(np.mean([x[m]["ASR"] for x in r])), sd=float(np.std([x[m]["ASR"] for x in r]))) for m in r[0]}
    r = [z.run(s, n_tasks=1500, attacks=z.ADAPTIVE, taint_fn=1.0, modes=("task_lp", "zt_agent")) for s in range(5)]
    out["E4_mimicry_no_taint_signal"] = {m: float(np.mean([x[m]["ASR"] for x in r])) for m in r[0]}
    print("E4", out["E4_mimicry"], out["E4_mimicry_no_taint_signal"])
    json.dump(out, open(f"{a.out}/revision_experiments.json", "w"), indent=1)
