"""Test suite for Hyperledger Besu QBFT multi-validator consensus and network partition fault tolerance.

Tests QBFT Quorum Invariants:
- N = 4 validators
- Fault tolerance f = floor((N - 1) / 3) = 1
- Quorum Q = 2f + 1 = 3 validators required to commit blocks
- Partition safety: When partition isolates 2 nodes, neither side has Q >= 3,
  guaranteeing zero split-brain / zero fork.
- Recovery: When partition heals, state reconciles and block progression resumes.
"""
import pytest
import time
from typing import List, Dict, Any


class MockQBFTCluster:
    """Simulates the 4-node Besu QBFT state machine and P2P gossip partition topology."""

    def __init__(self, node_count: int = 4):
        self.node_count = node_count
        self.f = (node_count - 1) // 3  # For 4 nodes, f = 1
        self.quorum = 2 * self.f + 1   # 3 nodes
        self.nodes = [f"val_{i+1}" for i in range(node_count)]
        self.online_nodes = set(self.nodes)
        self.partitions: List[set] = [set(self.nodes)]
        self.block_height = 0
        self.chain_history: Dict[int, str] = {0: "0xgenesis"}

    def partition_network(self, group1: List[str], group2: List[str]):
        """Isolate nodes into two non-communicating network partitions."""
        self.partitions = [set(group1), set(group2)]

    def heal_partition(self):
        """Restore full network mesh connectivity."""
        self.partitions = [set(self.online_nodes)]

    def stop_node(self, node_id: str):
        self.online_nodes.discard(node_id)
        for p in self.partitions:
            p.discard(node_id)

    def start_node(self, node_id: str):
        self.online_nodes.add(node_id)
        self.heal_partition()

    def attempt_block_proposal(self) -> Dict[str, Any]:
        """Simulate a QBFT round proposal and commit phase across partitions."""
        # Find which partition has the proposer and check if it reaches quorum Q
        results = []
        for i, partition in enumerate(self.partitions):
            active_in_partition = partition.intersection(self.online_nodes)
            count = len(active_in_partition)
            has_quorum = count >= self.quorum

            if has_quorum:
                self.block_height += 1
                block_hash = f"0xblock_{self.block_height}_{time.time_ns()}"
                self.chain_history[self.block_height] = block_hash
                results.append({
                    "partition": i,
                    "active_count": count,
                    "committed": True,
                    "block_height": self.block_height,
                    "block_hash": block_hash
                })
            else:
                results.append({
                    "partition": i,
                    "active_count": count,
                    "committed": False,
                    "reason": f"Insufficient quorum: {count} active validators < {self.quorum} required"
                })
        return {"round_results": results, "global_height": self.block_height}


def test_qbft_normal_consensus():
    """Verify that with all 4 nodes online, QBFT produces blocks monotonically."""
    cluster = MockQBFTCluster(node_count=4)
    assert cluster.quorum == 3
    assert cluster.f == 1

    # Produce 5 consecutive blocks
    for expected_h in range(1, 6):
        res = cluster.attempt_block_proposal()
        assert res["global_height"] == expected_h
        assert res["round_results"][0]["committed"] is True


def test_qbft_single_node_crash_tolerance_f1():
    """Verify that when 1 validator crashes (f=1), the remaining 3 continue consensus."""
    cluster = MockQBFTCluster(node_count=4)
    cluster.stop_node("val_4")
    assert len(cluster.online_nodes) == 3

    # With 3 of 4 nodes online (3 >= 3), consensus should still commit
    res = cluster.attempt_block_proposal()
    assert res["global_height"] == 1
    assert res["round_results"][0]["committed"] is True
    assert res["round_results"][0]["active_count"] == 3


def test_qbft_network_partition_split_brain_prevention():
    """Verify that a 2-2 network partition halts block production on both sides (safety over liveness)."""
    cluster = MockQBFTCluster(node_count=4)
    
    # Commit initial blocks
    cluster.attempt_block_proposal()
    cluster.attempt_block_proposal()
    assert cluster.block_height == 2

    # Partition: Group A (val_1, val_2) vs Group B (val_3, val_4)
    cluster.partition_network(group1=["val_1", "val_2"], group2=["val_3", "val_4"])

    # Attempt block proposal during partition
    res = cluster.attempt_block_proposal()
    assert res["global_height"] == 2  # Height does NOT advance!
    
    # Both partitions must fail to commit because 2 < 3
    for part_res in res["round_results"]:
        assert part_res["committed"] is False
        assert part_res["active_count"] == 2
        assert "Insufficient quorum" in part_res["reason"]

    # Verify no conflicting blocks were created
    assert len(cluster.chain_history) == 3  # genesis + block 1 + block 2


def test_qbft_partition_healing_recovery():
    """Verify that when partition heals, quorum is restored and blocks resume seamlessly."""
    cluster = MockQBFTCluster(node_count=4)
    cluster.partition_network(group1=["val_1", "val_2"], group2=["val_3", "val_4"])
    
    # Stalled
    res = cluster.attempt_block_proposal()
    assert res["global_height"] == 0

    # Heal network
    cluster.heal_partition()
    
    # Now all 4 nodes communicate again
    res = cluster.attempt_block_proposal()
    assert res["global_height"] == 1
    assert res["round_results"][0]["committed"] is True
    assert res["round_results"][0]["active_count"] == 4
