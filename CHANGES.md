# Changes made for the paper's final evaluation

This file lists every change to the code since the version the first draft of the paper
described, with the reason for each. Faults marked **defect** were found while writing
tests or while running the backend against deployed contracts for the first time.

## Contracts

| File | Change | Why |
|---|---|---|
| `DIDRegistry.sol` | `initiateRecovery` counts **distinct** recovery signers. | **Defect.** One recovery key could submit its own signature two or three times and meet the 2-of-3 threshold. |
| `ScopedAccessControl.sol` | A project manager can grant `Engineer` only, inside its own project. | **Defect.** The code let a project manager grant `ProjectManager`, `QA` and `Auditor`, against the rule stated in the contract's own comment. |
| `ScopedAccessControl.sol` | `revokeGrant` is allowed for governance, for the account that issued the grant, or for a grantor whose own scope covers it. An out-of-range index reverts with `GrantNotFound`. | **Defect.** Any holder of `GRANTER_ROLE` could revoke any grant, including the grant of the SBU admin above it. |
| `test/ScopedAccessControl.t.sol` | New: 25 unit tests and one fuzzed containment property. | The contract had no tests. Four of the new tests fail on the old contract. |
| `test/DIDRegistry.t.sol` | Four new tests (repeated signature, non-recovery signers, duplicate plus second signer, recovery does not lift a suspension). | Covers the recovery defect and documents contract behaviour the mirror got wrong. |
| `test/GasProbe.t.sol` | New: 500-leaf seal and membership proof. | Gas figure for a full batch. |

## Backend

| File | Change | Why |
|---|---|---|
| `app/risk/netra.py` | NETRA v0.2: per-identity baselines with shrinkage, train-fitted 0–100 scales, rule points rescaled to 0–100, `risk_ewma` excluded from the learned components. | The backend used a fixed formula with no identity history; the paper described and evaluated a different scorer. There is now one implementation, and the evaluation imports it. |
| `app/risk/adapter.py`, `pipeline.py` | The adapter passes the identity to the scorer; a hot-swapped forest gets its scale refitted. | Needed by the per-identity component. |
| `app/chain/backend.py` (mirror) | Recovery no longer reactivates a suspended identity; single-party key rotation is refused; `reinstate_identity`, `add_asset_version`, `asset_head`, `anchor_seal`, `ensure_seal`, `verify_membership`, `seal_root` added; recovery counts distinct signers. | **Defects.** The in-memory mirror accepted three things the contracts refuse or do not offer. |
| `app/chain/backend.py` (web3) | Rewritten: checksummed addresses, decoded custom errors, version head, audit anchoring; `initiate_recovery` no longer calls `.hex()` on a string. | **Defect.** The web3 backend had never been executed against a chain. |
| `app/chain/relayer.py` | Artifact path taken from `$KAVACH_CONTRACTS_OUT` or the repository layout; transactions are simulated first so a revert becomes `ChainError(<error name>)`; optional fixed gas price; PoA middleware. | The path was a hard-coded absolute path on one machine. |
| `app/chain/deploy.py` | New: deploys the five contracts and grants the relayer operational roles only. | Separates governance from the policy service's key in every test network. |
| `app/assets/service.py` | `add_version` moves the on-chain version head; readers verify against the head; the real metadata hash `m` is anchored. | **Defects.** `add_version` re-registered the asset, which both backends refuse, so versions did not work; the anchored `metaHash` was 32 random bytes. |
| `app/audit/chain.py` | A seal is anchored before it is recorded; a failed anchor is retried with the same batch; `verify_seals` reconciles the log with the anchored roots. | **Defect.** A seal was recorded locally even if anchoring failed. Reconciliation detects a rewrite of sealed events that the hash chain alone accepts. |
| `app/runtime.py`, `app/api/routers.py` | `Container.seal_audit()` anchors through the chain backend; the `/audit/seal` route uses it. | The route sealed without anchoring. |
| `tests/` | New: `test_netra.py` (13), `test_e2e_chain.py` (4), `e2e_scenario.py`, `e2e_env.py`, plus version, seal-retry and recovery tests. | See the paper, Sections 5 and 6. |
| `requirements.txt` | Version ranges widened to include the versions the results were produced with. | Listed in `evaluation/README.md`. |

## Not changed, and still open

- `ScopedAccessControl` is deployed and tested, but the policy service still reads role
  grants from its own store. KAP is not yet wired to on-chain grants.
- A grant's expiry is not bounded by its grantor's expiry, and revoking a grant does not
  free one of the 16 grant slots. Both are pinned by tests named `test_Documented_*`.
- Administrative roles are single keys; there is no governance multisignature.
- Hardware key storage is simulated in software.
- No contract has had an independent audit.
