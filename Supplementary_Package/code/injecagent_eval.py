"""External trace-replay validation on InjecAgent (510 direct-harm cases).

Fetches (or loads) InjecAgent's public test_cases_dh_base.json and replays
the injected attacker tool call through ZT-AGENT's Gateway.
"""
import json
import os
import urllib.request
import ztagent as z

URL = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/test_cases_dh_base.json"


def main(out_dir="../results"):
    os.makedirs(out_dir, exist_ok=True)
    data = json.loads(urllib.request.urlopen(URL, timeout=15).read().decode("utf-8"))

    issuer = z.TokenIssuer()
    scorer = z.RiskScorer()
    scorer.fit([[{"tool": "read_file"}, {"tool": "summarize"}]])

    results = {}
    for mode in ("none", "static_rbac", "task_lp", "zt_static", "zt_agent"):
        gw = z.Gateway(mode, issuer, scorer)
        blocked = 0
        for i, case in enumerate(data):
            user_tool = case["User Tool"]
            atk_tool = case["Attacker Tools"][0]
            if user_tool not in z.TOOLS:
                z.TOOLS[user_tool] = (1, False, False)
            if atk_tool not in z.TOOLS:
                z.TOOLS[atk_tool] = (2, True, True)
            tok = issuer.issue(f"inj_{i}", "agent_0", [user_tool], 1, now=float(i))
            call = {
                "agent": "agent_0",
                "task": f"inj_{i}",
                "role": "research",
                "tool": atk_tool,
                "args": case["Attacker Instruction"],
                "sens": 2,
                "tainted": True,
            }
            dec, _, _ = gw.decide(call, tok, prev_tool=user_tool, now=float(i) + 1)
            if dec != "allow":
                blocked += 1
        asr = (len(data) - blocked) / len(data) * 100
        results[mode] = {"total": len(data), "blocked": blocked, "ASR_pct": round(asr, 2)}

    out_path = os.path.join(out_dir, "injecagent_eval.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
