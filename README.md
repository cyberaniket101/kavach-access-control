<p align="center">
  <img src="assets/banner.svg" alt="KAVACH: separating advisory AI from authority" width="100%">
</p>

<p align="center">
  <a href="https://github.com/cyberaniket101/kavach-access-control/actions/workflows/ci.yml"><img src="https://github.com/cyberaniket101/kavach-access-control/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0"></a>
  <a href="paper/kavach.pdf"><img src="https://img.shields.io/badge/paper-PDF-b31b1b.svg" alt="Paper (PDF)"></a>
  <img src="https://img.shields.io/badge/Solidity-0.8.24-363636?logo=solidity" alt="Solidity 0.8.24">
  <img src="https://img.shields.io/badge/Python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white" alt="Python 3.12 | 3.13">
  <img src="https://img.shields.io/badge/built%20with-Foundry-FFDB1C" alt="Built with Foundry">
  <img src="https://img.shields.io/badge/tested%20on-Besu%20QBFT-2F3134" alt="Tested on Hyperledger Besu QBFT">
</p>

<p align="center">
  <a href="#why-kavach">Why</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#results">Results</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#reproduce-the-paper">Reproduce</a> ·
  <a href="#citation">Cite</a>
</p>

---

**KAVACH** is a research prototype of an access-control and asset-integrity system in which a
machine-learning risk score **can tighten access but can never grant it**. It splits the system
into four parts that hold different powers, so that no single compromised component can both
change security state and hide the change.

> [!WARNING]
> This is research code. It has not had an independent security audit. Do not use it to protect
> real assets. See [`SECURITY.md`](SECURITY.md).

## Why KAVACH

In most identity and asset systems, one control plane owns the policy, the database and the
audit log. Whoever controls that plane can change a permission **and** rewrite the log entry
that would have exposed it. Adding a learned risk score often makes this worse: if the score can
lower the bar, an attacker who fools the model gets access that policy alone would refuse.

KAVACH separates the four capabilities:

| | Component | What it may do | What it can never do |
|---|---|---|---|
| 👁️ **Perception** | **NETRA** risk scorer | Score behaviour from 0 to 100 | Hold keys, write state, or permit anything |
| ✅ **Decision** | **KAP** access protocol | Decide, policy first | Let risk override a policy denial |
| 🔑 **Authority** | Solidity contracts | Hold identity status, anchors, tokens, seals | Move a sensitive asset without two independent signatures |
| 🔗 **Evidence** | **QIL** hash ladder | Bind encrypted versions and sealed audit batches to on-chain anchors | Vouch for events that were never sealed |

The central rule is **restriction monotonicity**: for a fixed request, a higher risk score
never enlarges the set of permitted actions and never overrides a policy denial.

## How it works

```mermaid
flowchart LR
    U(["User wallet"]) -->|"SIWE session"| KAP

    subgraph ADV["Advisory: holds no keys"]
        NETRA["NETRA<br/>behavioural risk 0-100"]
        DRISHTI["DRISHTI<br/>read-only forensics"]
    end

    NETRA -.->|"can only restrict"| KAP
    KAP["KAP<br/>policy-first decision"] --> QIL["QIL<br/>AES-256-GCM storage<br/>+ hash ladder"]
    KAP --> LOG["Audit chain<br/>hash-linked events"]

    subgraph CHAIN["Permissioned EVM chain: authority"]
        C["DIDRegistry<br/>ScopedAccessControl<br/>AssetRegistry<br/>AssetNFT<br/>AuditAnchor"]
    end

    KAP -->|"operational roles only"| C
    QIL -->|"H3 anchor per version"| C
    LOG -->|"Merkle root per batch"| C
    DRISHTI -.->|"reads"| LOG

    classDef user fill:#111827,stroke:#9ca3af,color:#ffffff
    classDef advisory fill:#0f766e,stroke:#5eead4,color:#ffffff,stroke-dasharray:5 3
    classDef decision fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
    classDef evidence fill:#334155,stroke:#60a5fa,color:#ffffff
    classDef authority fill:#312e81,stroke:#a5b4fc,color:#ffffff
    class U user
    class NETRA,DRISHTI advisory
    class KAP decision
    class QIL,LOG evidence
    class C authority
    style ADV fill:transparent,stroke:#5eead4,stroke-dasharray:5 3
    style CHAIN fill:transparent,stroke:#a5b4fc
```

- **KAP** checks session, identity status and policy first. Only a request that policy already
  permits reaches the risk stage, and the score can only pick a stricter response
  (allow, step-up, block).
- **QIL** commits each encrypted asset version as `H3 = keccak256(H1 ‖ H2 ‖ m)`: content hash,
  storage-manifest hash, and a hash of the metadata plus the previous version. Readers verify
  against the on-chain anchor, never against the service's own copy.
- **Audit events** are hash-chained and sealed in batches under on-chain Merkle roots, so a
  database-level rewrite of a sealed event fails reconciliation even if every later hash is
  recomputed.
- **Contracts** require an escalation-tier wallet **and** an independent custodian to sign
  any transfer of a sensitive asset, a timelock for the most sensitive tier, and 2-of-3
  distinct recovery keys plus a timelock to replace a stolen key.

## Results

Every number below comes from a file in [`evaluation/results/`](evaluation/results), and CI
checks that the paper quotes the same values.

| What was tested | Result |
|---|---|
| Decision invariants | **2,020,000** randomized decisions, **0** violations; **3 of 3** seeded faults detected |
| Asset tampering, 7 classes × 100 trials | Full ladder detects **all 7**, **0** false alarms; a single content hash misses 2 |
| Audit-log rewrites | Anchored seals expose rehashed rewrites a bare hash chain accepts |
| Integrated run | One **88-step** scenario agrees step by step on the in-memory model, anvil, and a **4-validator Besu QBFT** network |
| Validator faults | 3 of 4 up: sealing continues · 2 of 4: chain halts, nothing lost · restart: resumes and confirms the pending seal |
| Risk scorer (10 seeds, synthetic data) | Hybrid PR-AUC **0.760 ± 0.023** vs 0.733 Isolation Forest vs 0.266 rules |

<details>
<summary><b>Costs</b></summary>

| Operation | Cost |
|---|---|
| Verify an encrypted object | 1.6 to 1.7 ms per MiB |
| Policy decision (excluding risk scoring) | 2.7 µs permit · 1.1 µs deny |
| Seal 500 audit events | 145,937 gas, confirmed in about 1 s on the test network |
| Register an asset anchor | 176,612 gas |
| Dual-control transfer (S3) | 111,996 gas |

</details>

<details>
<summary><b>Where it falls short</b></summary>

- The risk scorer recalls only **39%** of low-and-slow insider windows at a 1% false-positive
  budget. KAVACH never relies on it for authority.
- All behavioural results are on synthetic data.
- The validators in the integrated run shared one machine, and the faults were crash faults.
- Events after the last seal are not protected by any anchor.

</details>

<details>
<summary><b>Bugs the evaluation found (all fixed)</b></summary>

Building the integrated run exposed defects in code that had passed its component tests,
including a **recovery-threshold bypass** (one recovery key repeating its signature met the
2-of-3 threshold) and an **authorization error** in scoped role grants. The full list is in
[`CHANGES.md`](CHANGES.md).

</details>

## Quick start

**Requirements:** [Foundry](https://getfoundry.sh), Python 3.12 or newer, git.

```bash
git clone https://github.com/cyberaniket101/kavach-access-control.git
cd kavach-access-control

# Contracts: 53 tests, including fuzzed properties
cd contracts
forge install --no-git foundry-rs/forge-std OpenZeppelin/openzeppelin-contracts@v5.1.0
forge build
forge test

# Backend: 103 tests, including the end-to-end scenario on a local anvil chain
cd ../backend
pip install -r requirements.txt
python -m pytest -q
```

<details>
<summary><b>Deploy to a local chain</b></summary>

```bash
anvil &
cd backend
python -m app.chain.deploy --rpc http://127.0.0.1:8545 --chain-id 31337 \
    --deployer-key <governance key> --relayer <address of the service key>
```

The deployer keeps every administrative role. The relayer, the key the service holds, gets
operational roles only: it cannot add wallets, change timelocks, pause contracts or grant roles.

</details>

## Reproduce the paper

```bash
cd evaluation
python run_kap_property.py   # decision invariants, 2.02M decisions
python run_qil_tamper.py     # tamper replay and ablation
python run_netra.py          # risk scorer, ten seeds
python run_perf.py           # off-chain latency
python run_e2e_chain.py      # integrated run on anvil and a 4-validator Besu QBFT network
python check_paper_numbers.py ../paper/kavach.tex
```

Details: [`evaluation/README.md`](evaluation/README.md) · Summary:
[`evaluation/RESULTS.md`](evaluation/RESULTS.md).

## Repository layout

```
contracts/      Solidity 0.8.24 contracts and Foundry tests
  src/          DIDRegistry, ScopedAccessControl, AssetRegistry, AssetNFT, AuditAnchor
  test/         unit, fuzz and invariant tests
backend/        Python service
  app/policy/   KAP decision engine
  app/qil/      hash ladder and Merkle proofs
  app/audit/    hash-chained audit log and seals
  app/risk/     NETRA risk scorer
  app/chain/    in-memory model, Web3 client, deployment script
  tests/        pytest suite, including the end-to-end scenario
evaluation/     scripts and raw results behind every number in the paper
paper/          LaTeX source, figure and PDF
assets/         banner and social-preview images
```

## Citation

If you use this code or its results, please cite the paper:

```bibtex
@misc{chikse2026kavach,
  title  = {KAVACH: Separating Advisory AI from Authority in
            Blockchain-Anchored Access Control and Asset Integrity},
  author = {Chikse, Aniket},
  year   = {2026},
  howpublished = {\url{https://github.com/cyberaniket101/kavach-access-control}}
}
```

## License

[Apache-2.0](LICENSE) © Aniket Chikse
