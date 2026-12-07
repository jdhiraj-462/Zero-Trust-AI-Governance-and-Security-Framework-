# ZT-AGENT: supplementary material

Manuscript: "A Zero-Trust AI Governance and Security Framework for Autonomous Agentic AI:
Ensuring Trust, Accountability and System Reliability" (Journal of Reliable and Secure Computing).

## Contents
- submission/  cover letter, title page and manuscript (Word), ready to upload
- code/ztagent.py                  framework + benchmark generator + experiments
- code/make_figures.py             tables (CSV) and figures (PNG, 300 dpi)
- code/requirements.txt
- code/revision_experiments.py      10-seed CIs, paired test, provenance-noise and approver sweeps, adaptive attack
- code/injecagent_eval.py          external trace-replay validation on InjecAgent (510 cases)
- results/revision_experiments.json
- results/injecagent_eval.json     510-case InjecAgent external validation results
- results/main_runs.json           raw per-seed results (5 seeds)
- results/tau_sweep.json, ablation.json
- results/table_*.csv              tables reported in the paper
- figures/fig1..fig3               figures in the paper
- supplementary/S1_Supplementary_Methods.md  extra detail, full parameter list, reproducibility checklist
- supplementary/S2_sample_audit_ledger.jsonl sample of 50 hash-chained ledger records

## Reproduce (about 10 minutes on one CPU core)
    cd code
    pip install -r requirements.txt
    python ztagent.py --seeds 10 --out ../results
    python revision_experiments.py --out ../results
    python make_figures.py

All randomness is seeded (seeds 0-4). Latency figures depend on hardware.
