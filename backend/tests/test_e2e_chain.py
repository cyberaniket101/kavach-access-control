"""End-to-end scenario on the in-memory mirror and on deployed contracts.

The chain tests need the compiled contracts (`forge build` in contracts/) and the `anvil`
binary from Foundry on PATH (or $KAVACH_ANVIL); without them they are skipped. To run the
same scenario against another network, e.g. a Besu QBFT network, set
KAVACH_E2E_RPC, KAVACH_E2E_CHAIN_ID and KAVACH_E2E_DEPLOYER_KEY.
"""
import os

import pytest

from e2e_env import ANVIL_KEY, anvil, anvil_binary, artifacts_built, chain_env, mirror_env
from e2e_scenario import run_scenario

needs_anvil = pytest.mark.skipif(not (anvil_binary() and artifacts_built()),
                                 reason="needs anvil on PATH and `forge build` artifacts")


@pytest.fixture(scope="module")
def mirror_trace():
    return run_scenario(mirror_env())


@pytest.fixture(scope="module")
def anvil_run():
    with anvil() as url:
        env, deployment = chain_env("anvil", url, 31337, ANVIL_KEY, settle=0.5, automine=True)
        yield run_scenario(env), env, deployment


def test_scenario_on_mirror(mirror_trace):
    assert len(mirror_trace.steps) >= 70 and mirror_trace.checks >= 40


@needs_anvil
def test_scenario_on_deployed_contracts(anvil_run):
    trace, env, deployment = anvil_run
    assert len(trace.steps) >= 85
    # every state change went through the relayer, which holds no administrative role
    did = env.chain.r.did
    assert not did.functions.hasRole(did.functions.GOVERNANCE_ROLE().call(), deployment["relayer"]).call()
    assert not did.functions.hasRole(did.functions.DEFAULT_ADMIN_ROLE().call(), deployment["relayer"]).call()


@needs_anvil
def test_mirror_and_contracts_agree_step_by_step(mirror_trace, anvil_run):
    """Differential check: the mirror accepts and refuses exactly what the contracts do."""
    chain_steps = anvil_run[0].steps
    n = len(mirror_trace.steps)
    assert chain_steps[:n] == mirror_trace.steps
    # the remaining steps are authority checks that only exist on a real chain
    assert all(outcome == "refused" for _, outcome in chain_steps[n:])


@pytest.mark.skipif(not os.environ.get("KAVACH_E2E_RPC"), reason="set KAVACH_E2E_RPC to run")
def test_scenario_on_external_network(mirror_trace):
    env, _ = chain_env("external", os.environ["KAVACH_E2E_RPC"], int(os.environ["KAVACH_E2E_CHAIN_ID"]),
                       os.environ["KAVACH_E2E_DEPLOYER_KEY"],
                       timelock=int(os.environ.get("KAVACH_E2E_TIMELOCK", "6")),
                       settle=float(os.environ.get("KAVACH_E2E_SETTLE", "5")), receipt_timeout=120)
    trace = run_scenario(env)
    assert trace.steps[:len(mirror_trace.steps)] == mirror_trace.steps
