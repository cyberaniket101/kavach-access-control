# KAVACH

Research prototype and evaluation for the paper

> **KAVACH: Separating Advisory AI from Authority in Blockchain-Anchored Access Control and Asset Integrity**
> Aniket Chikse

KAVACH separates four capabilities so that no single component can both change security
state and hide the change:

| Capability | Component | What it may do |
|---|---|---|
| Perception | **NETRA**, a behavioural risk scorer | Advise. It holds no keys and cannot grant anything. |
| Decision | **KAP**, a policy-first access protocol | Decide. Risk can only make the decision stricter. |
| Authority | Solidity contracts on a permissioned EVM chain | Hold identity status, asset anchors, tokens and seals; check signatures for sensitive transfers and key recovery. |
| Evidence | **QIL**, a layered hash construction | Bind encrypted asset versions and sealed audit batches to on-chain anchors. |

This is a research prototype. It has not had an independent security audit and is not
ready for production use. `CHANGES.md` lists the defects found and fixed during the
evaluation, and what is still open.

## Layout

```
contracts/                 five Solidity 0.8.24 contracts
  src/                     DIDRegistry, ScopedAccessControl, AssetRegistry, AssetNFT, AuditAnchor
  test/                    Foundry tests (53)
backend/                   Python service
  app/policy/              KAP decision engine
  app/qil/                 hash ladder, Merkle proofs
  app/audit/               hash-chained audit log and seals
  app/risk/                NETRA risk scorer
  app/chain/               in-memory model, Web3 client, deployment script
  tests/                   pytest suite (103), including the end-to-end scenario
evaluation/                scripts behind every number in the paper
  results/                 raw outputs of the reported runs
  RESULTS.md               one-page summary of the results
paper/                     LaTeX source, figure and PDF
CHANGES.md                 defects found and fixed during the evaluation
```

## Get the code

```bash
git clone https://github.com/cyberaniket101/kavach-access-control.git
cd kavach-access-control
```

## Run the tests

Contracts (needs [Foundry](https://github.com/foundry-rs/foundry)):

```bash
cd contracts
forge install foundry-rs/forge-std OpenZeppelin/openzeppelin-contracts@v5.1.0
forge test
```

Backend (Python 3.11 or newer; the results were produced with 3.13):

```bash
cd backend
pip install -r requirements.txt
python -m pytest
```

The end-to-end tests in `backend/tests/test_e2e_chain.py` deploy the contracts to a local
`anvil` chain and run one scenario against both the in-memory model and the contracts.
They need `anvil` on `PATH` and `forge build` to have been run; otherwise they are skipped.

## Reproduce the paper's results

See `evaluation/README.md` for details and `evaluation/RESULTS.md` for a summary. In short:

```bash
cd evaluation
python run_kap_property.py   # decision invariants, 2.02 million decisions
python run_qil_tamper.py     # tamper replay and ablation
python run_netra.py          # risk scorer, ten seeds
python run_perf.py           # off-chain latency
python run_e2e_chain.py      # integrated run on anvil and a 4-validator Besu QBFT network
```

## Deploy to a local chain

```bash
anvil &
cd backend
python -m app.chain.deploy --rpc http://127.0.0.1:8545 --chain-id 31337 \
    --deployer-key <governance key> --relayer <address of the service's key>
```

The deployer keeps every administrative role. The relayer, which is the key the service
holds, gets operational roles only.

## License

Apache-2.0. See `LICENSE`.

## Cite

```bibtex
@misc{chikse2026kavach,
  title  = {KAVACH: Separating Advisory AI from Authority in Blockchain-Anchored Access Control and Asset Integrity},
  author = {Chikse, Aniket},
  year   = {2026},
  note   = {Preprint}
}
```
