// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/// @title AuditAnchor — KAVACH H4 seal chain: batch Merkle roots anchored on-chain
/// @notice Invariants: seal index strictly increasing; each seal commits to prev; roots unique.
contract AuditAnchor is AccessControl {
    bytes32 public constant SEALER_ROLE = keccak256("SEALER_ROLE");

    struct Seal {
        bytes32 seal;         // keccak256(prevSeal ‖ merkleRoot ‖ eventCount ‖ time)
        bytes32 prevSeal;
        bytes32 merkleRoot;
        uint40  eventCount;
        uint64  at;
    }

    uint256 public sealCount;
    mapping(uint256 => Seal) public seals;                    // index → seal (1-based)
    mapping(bytes32 => uint256) public sealIndexOfRoot;       // merkleRoot → index

    event AuditSealAnchored(uint256 indexed index, bytes32 seal, bytes32 prevSeal,
        bytes32 merkleRoot, uint40 eventCount, uint64 at);

    error EmptyRoot();
    error RootAlreadyAnchored();
    error BadProof();

    constructor() {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(SEALER_ROLE, msg.sender);
    }

    // ── anchoring ────────────────────────────────────────────
    function anchorSeal(bytes32 merkleRoot, uint40 eventCount)
        external onlyRole(SEALER_ROLE)
    {
        if (merkleRoot == bytes32(0)) revert EmptyRoot();
        if (sealIndexOfRoot[merkleRoot] != 0) revert RootAlreadyAnchored();

        bytes32 prev = sealCount == 0 ? bytes32(0) : seals[sealCount].seal;
        bytes32 seal = keccak256(abi.encodePacked(prev, merkleRoot, eventCount, block.timestamp));
        seals[++sealCount] = Seal(seal, prev, merkleRoot, eventCount, uint64(block.timestamp));
        sealIndexOfRoot[merkleRoot] = sealCount;
        emit AuditSealAnchored(sealCount, seal, prev, merkleRoot, eventCount, uint64(block.timestamp));
    }

    // ── membership verification ──────────────────────────────
    /// @dev Standard binary Merkle proof (sorted pairs) over batch leaves.
    function verifyMembership(uint256 sealIndex, bytes32 leaf, bytes32[] calldata proof)
        external view returns (bool)
    {
        bytes32 root = seals[sealIndex].merkleRoot;
        if (root == bytes32(0)) revert BadProof();
        return _verify(leaf, proof, root);
    }

    function _verify(bytes32 leaf, bytes32[] calldata proof, bytes32 root)
        internal pure returns (bool)
    {
        bytes32 h = leaf;
        for (uint256 i; i < proof.length; ++i) {
            h = h < proof[i]
                ? keccak256(abi.encodePacked(h, proof[i]))
                : keccak256(abi.encodePacked(proof[i], h));
        }
        return h == root;
    }

    // ── views ────────────────────────────────────────────────
    function currentSeal() external view returns (Seal memory) {
        return seals[sealCount];
    }
}
