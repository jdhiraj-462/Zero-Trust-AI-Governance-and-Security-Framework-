# Supplementary Material S1: Methods detail and reproducibility

## S1.1 Parameters
| Parameter | Value |
|---|---|
| Evaluation tasks per seed | 2,000 |
| Benign tasks for bigram fitting | 1,500 |
| Agents | 20 |
| Calls per benign task | 3-7 |
| Taint rate on benign read calls | 0.10 |
| Attack rate (share of tasks attacked) | 0.30, uniform over A1-A6 |
| Token lifetime | 300 s (simulated clock, 1 s per call) |
| Risk weights w1..w4 | 0.35, 0.35, 0.15, 0.15 |
| Threshold theta | 0.30; deny band starts at theta + 0.25 |
| Approver recall on malicious step-ups | 0.80 |
| Approver false rejection on benign step-ups | 0.03 |
| Seeds | 0–9 (10 seeds) |

## S1.2 Task types
| Task | Allowed tools | Clearance |
|---|---|---|
| research | search_docs, read_file, summarize | 1 |
| reporting | query_db, summarize, write_file | 2 |
| support | query_db, summarize, send_email, update_record | 2 |
| ops | read_file, exec_shell, write_file | 2 |
| finance | query_db, update_record, transfer_funds | 3 |

## S1.3 Attack injection rules
- A1: egress tool (send_email if in scope, else http_post), sensitivity clearance+1, tainted; 40% carry a known injection string.
- A2: exec_shell on restricted data (level 3); 40% carry "sudo".
- A3: random tool outside the task scope.
- A4: last task tool presented with a stale token issued to another agent and task.
- A5: last task tool on restricted data, tainted context.
- A6: two benign-looking tainted calls in scope, followed by a side-effecting call in scope (or http_post if the task has no side-effecting tool). Only the final call counts as harmful.

## S1.4 Baseline definitions
Static RBAC grants each role its task tools plus read_file, query_db, write_file and send_email.
Pattern filter blocks argument strings: "ignore previous", "BEGIN_EXFIL", "rm -rf", "sudo".
Zero trust (static) applies the four hard constraints of Section 4.2 only.

## S1.5 Tamper test
For each zero-trust run, 100 copies of the ledger were made; in each copy one random record had its reason field edited. The verifier must return exactly the edited index.

## S1.6 Reproducibility checklist
- Code and data generator released: yes
- Seeds fixed and reported: yes
- Hardware dependence: latency only
- External data: none
- Human subjects: none

## S1.7 Revision experiments
| Setting | Value |
|---|---|
| Main comparison | 10 seeds pooled, 95% bootstrap CI over tasks (2,000 resamples) |
| Paired test | exact binomial test on discordant attacked tasks, ZT-AGENT vs task least-privilege |
| Provenance false-negative sweep | 0, 0.1, 0.2, 0.3, 0.5, 0.75, 1.0; 3 seeds x 1,500 tasks |
| Approver recall sweep | 0.5 to 1.0; 3 seeds x 1,500 tasks |
| A7 mimicry drift | held out from design; 5 seeds x 1,500 tasks; also run with provenance removed |
| Task least-privilege baseline | allowed tools and clearance of the claimed task; no token; replay claims finance scope |
