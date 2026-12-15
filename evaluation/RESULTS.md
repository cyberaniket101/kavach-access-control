# Results at a glance

Every figure below is read from a file in `results/`. `check_paper_numbers.py` verifies
that the paper quotes the same values.

| Question | Result | Source file | Paper |
|---|---|---|---|
| RQ1 Decision invariants | 2,020,000 decisions, 0 violations; 3 of 3 seeded faults detected | `kap_property_results.json` | Section 6.1 |
| RQ1 Contract tests | 53 Foundry tests pass, including 5 fuzzed properties | `forge_test_gas_report.txt` | Sections 5, 6.1 |
| RQ1 Backend tests | 102 pass, 1 skipped (needs an external network) | `pytest_summary.txt` | Section 5 |
| RQ2 Asset tampering | Full ladder detects 7 of 7 classes, 0 false alarms in 100 trials each | `qil_tamper_results.json` | Table 2 |
| RQ2 Audit tampering | Anchored seals expose rehashed rewrites; the unsealed tail is unprotected | `qil_tamper_results.json` | Table 3 |
| RQ3 Risk scorer | Hybrid PR-AUC 0.760 ± 0.023; Isolation Forest 0.733; rules 0.266 (10 seeds) | `netra_v2_results.json` | Tables 4, 5, Figure 2 |
| RQ3 Weak spot | 39% recall on low-and-slow insider windows at a 1% false-positive budget | `netra_v2_results.json` | Table 5 |
| RQ4 Off-chain cost | Verify 1.6 to 1.7 ms per MiB; policy decision 2.7 µs | `perf_results.json` | Table 6 |
| RQ4 On-chain cost | Seal of 500 events 145,937 gas; asset registration 176,612 gas | `e2e_results.json` | Table 7 |
| RQ5 Integrated run | 88-step scenario; model, anvil and 4-validator Besu QBFT agree on all 71 shared steps | `e2e_results.json` | Section 6.5 |
| RQ5 Validator faults | 3 of 4: sealing continues. 2 of 4: chain halts, nothing lost. Restart: resumes after 74 s | `e2e_results.json` | Table 9 |

## Result files

| File | Produced by | Deterministic |
|---|---|---|
| `kap_property_results.json` | `run_kap_property.py` | yes (seeded) |
| `qil_tamper_results.json` | `run_qil_tamper.py` | yes (seeded) |
| `netra_v2_results.json` | `run_netra.py` | yes (seeded), except timing fields |
| `perf_results.json` | `run_perf.py` | no (machine timings) |
| `e2e_results.json` | `run_e2e_chain.py` | outcomes yes; timings no; gas varies by a few tens |
| `forge_test_gas_report.txt` | `forge test --gas-report` | yes |
| `pytest_summary.txt` | `python -m pytest -q` | yes |
