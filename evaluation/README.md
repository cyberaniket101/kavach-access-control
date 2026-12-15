# Evaluation scripts

These scripts produce every number in Section 6 of the paper. Run them from inside this
folder; they import the deployed code from `../backend`.

```bash
pip install -r ../backend/requirements.txt matplotlib
python run_kap_property.py   # RQ1  decision invariants and seeded faults      (~10 s)
python run_qil_tamper.py     # RQ2  tamper replay and ablation (Tables 2, 3)   (~90 s)
python run_netra.py          # RQ3  risk scorer, ten seeds (Tables 4, 5)       (~25 s)
python make_fig.py results/netra_v2_results.json    # Figure 2
python run_perf.py           # RQ4  off-chain latency (Table 6)                (~40 s)
python run_e2e_chain.py      # RQ4/RQ5  gas, integrated run, validator faults  (~5 min)
```

Contract tests and the gas report:

```bash
cd ../contracts && forge test --gas-report
```

## The integrated run

`run_e2e_chain.py` runs the scenario in `../backend/tests/e2e_scenario.py` three times:
against the in-memory model, against contracts on `anvil`, and against contracts on a
four-validator Hyperledger Besu QBFT network that `besu_qbft.py` starts on this machine.
It then stops and restarts validators and records what happens.

It needs:

- `forge build` run once in `../contracts`
- `anvil` on `PATH`, or `KAVACH_ANVIL=/path/to/anvil`
- Besu with Java 21 or newer, on `PATH` or `KAVACH_BESU=/path/to/besu`

Either chain is skipped if its binary is missing (`--skip-anvil`, `--skip-besu`).

## Files

| File | Purpose |
|---|---|
| `sim.py` | Synthetic enterprise simulator: identities, benign episodes, five attack scenarios |
| `netra_v2.py` | Thin wrapper that exposes the backend's NETRA engine to the evaluation |
| `run_*.py` | One script per research question |
| `besu_qbft.py` | Starts, stops and restarts a local Besu QBFT network |
| `make_fig.py` | Precision-recall figure |
| `_paths.py` | Finds `../backend` |
| `check_paper_numbers.py` | Checks that the paper quotes the values in `results/` |
| `results/` | Raw outputs of the runs reported in the paper |
| `RESULTS.md` | One-page summary of the results |

## Notes on reproducibility

- The risk-scorer, property and tamper results are seeded and reproduce exactly.
- Latency and confirmation times depend on the machine. The saved results come from a
  2-vCPU Linux VM (Intel Xeon 2.1 GHz, 8 GB RAM) with Python 3.13.18, NumPy 2.5.3,
  scikit-learn 1.9.1, cryptography 50.0.1, web3.py 8.0.0, Foundry 1.5.1, solc 0.8.24,
  OpenZeppelin Contracts 5.1.0 and Besu 25.12.0 on OpenJDK 21.
- Gas values are deterministic for a given contract build and call sequence.
- The simulator is synthetic. Absolute detection numbers do not transfer to real data.
