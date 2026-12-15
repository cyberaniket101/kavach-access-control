// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {AuditAnchor} from "../src/AuditAnchor.sol";

/// Gas probe for the audit-seal path (added for the paper's cost table; no assertions on gas).
contract GasProbe is Test {
    AuditAnchor anchor;

    function setUp() public { anchor = new AuditAnchor(); }

    function _root(bytes32[] memory leaves) internal pure returns (bytes32) {
        uint256 n = leaves.length;
        while (n > 1) {
            uint256 m = (n + 1) / 2;
            for (uint256 i; i < m; ++i) {
                bytes32 a = leaves[2 * i];
                bytes32 b = 2 * i + 1 < n ? leaves[2 * i + 1] : a;
                leaves[i] = a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
            }
            n = m;
        }
        return leaves[0];
    }

    function _proof(bytes32[] memory leaves, uint256 idx) internal pure returns (bytes32[] memory proof) {
        uint256 n = leaves.length; uint256 depth; uint256 t = n;
        while (t > 1) { t = (t + 1) / 2; ++depth; }
        proof = new bytes32[](depth);
        uint256 d;
        while (n > 1) {
            uint256 sib = idx ^ 1;
            proof[d++] = sib < n ? leaves[sib] : leaves[idx];
            uint256 m = (n + 1) / 2;
            for (uint256 i; i < m; ++i) {
                bytes32 a = leaves[2 * i];
                bytes32 b = 2 * i + 1 < n ? leaves[2 * i + 1] : a;
                leaves[i] = a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
            }
            n = m; idx /= 2;
        }
    }

    function test_SealAndMembership500() public {
        bytes32[] memory leaves = new bytes32[](500);
        for (uint256 i; i < 500; ++i) leaves[i] = keccak256(abi.encodePacked("event", i));
        bytes32[] memory copy1 = new bytes32[](500);
        bytes32[] memory copy2 = new bytes32[](500);
        for (uint256 i; i < 500; ++i) { copy1[i] = leaves[i]; copy2[i] = leaves[i]; }
        bytes32 root = _root(copy1);
        anchor.anchorSeal(root, 500);                                   // first seal
        anchor.anchorSeal(keccak256("second-batch"), 500);              // steady-state seal
        anchor.anchorSeal(keccak256("third-batch"), 500);
        bytes32[] memory proof = _proof(copy2, 123);
        assertEq(proof.length, 9);
        assertTrue(anchor.verifyMembership(1, leaves[123], proof));
        assertFalse(anchor.verifyMembership(1, keccak256("forged"), proof));
        vm.expectRevert(AuditAnchor.RootAlreadyAnchored.selector);
        anchor.anchorSeal(root, 500);                                   // duplicate root rejected
    }
}
