// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {IDIDRegistry} from "./IDIDRegistry.sol";
/// @title AssetRegistry — KAVACH QIL anchors (H3), asset records, locks, attestations
/// @notice Invariant: H3 never mutates; new versions append via events (prevVersionH3 chain).
contract AssetRegistry is AccessControl, Pausable {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant ATTESTER_ROLE = keccak256("ATTESTER_ROLE");
    bytes32 public constant LOCKER_ROLE = keccak256("LOCKER_ROLE");

    enum AssetStatus { None, Active, Locked, Burned }

    struct AssetRecord {
        bytes32 h3;              // keccak256(H1 ‖ H2 ‖ metaHash) — immutable
        bytes32 metaHash;
        uint16  assetClass;      // 0 doc, 1 cert, 2 equipment, 3 license, 4 IP
        uint8   sensitivity;     // 1..5
        uint128 sbuId;
        uint128 projectId;
        address ownerDid;        // anchor address
        AssetStatus status;
        uint64  registeredAt;
    }

    IDIDRegistry public immutable didRegistry;

    mapping(uint256 => AssetRecord) public assets;
    mapping(uint256 => bytes32) public versionHead;     // assetId → current H3
    uint256 public assetCount;

    event AssetRegistered(uint256 indexed assetId, bytes32 h3, bytes32 metaHash,
        uint16 assetClass, uint8 sensitivity, uint128 sbu, uint128 project, address indexed owner);
    event AssetVersionAdded(uint256 indexed assetId, bytes32 newH3, bytes32 prevH3);
    event AssetLocked(uint256 indexed assetId, address indexed by);
    event AssetUnlocked(uint256 indexed assetId, address indexed by);
    event AttestationAdded(uint256 indexed assetId, address indexed attester, bytes32 h1, bytes32 saltHash);

    error AssetExists();
    error AssetNotFound();
    error BadSensitivity();
    error OwnerInactive();
    error AssetLocked_();
    error NotOwner();
    error EmptyH3();

    constructor(address _didRegistry) {
        didRegistry = IDIDRegistry(_didRegistry);
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(MINTER_ROLE, msg.sender);
        _grantRole(ATTESTER_ROLE, msg.sender);
        _grantRole(LOCKER_ROLE, msg.sender);
    }

    // ── registration ─────────────────────────────────────────
    function registerAsset(
        uint256 assetId,
        bytes32 h3,
        bytes32 metaHash,
        uint16 assetClass,
        uint8 sensitivity,
        uint128 sbu,
        uint128 project,
        address ownerDid
    ) external onlyRole(MINTER_ROLE) whenNotPaused {
        if (assets[assetId].status != AssetStatus.None) revert AssetExists();
        if (h3 == bytes32(0)) revert EmptyH3();
        if (sensitivity < 1 || sensitivity > 5) revert BadSensitivity();
        if (didRegistry.statusOf(ownerDid) != IDIDRegistry.IdentityStatus.Active) revert OwnerInactive();

        assets[assetId] = AssetRecord({
            h3: h3, metaHash: metaHash, assetClass: assetClass, sensitivity: sensitivity,
            sbuId: sbu, projectId: project, ownerDid: ownerDid,
            status: AssetStatus.Active, registeredAt: uint64(block.timestamp)
        });
        versionHead[assetId] = h3;
        assetCount += 1;
        emit AssetRegistered(assetId, h3, metaHash, assetClass, sensitivity, sbu, project, ownerDid);
    }

    // ── versions (append-only H3 chain) ──────────────────────
    function addVersion(uint256 assetId, bytes32 newH3, bytes32 newMetaHash)
        external onlyRole(MINTER_ROLE) whenNotPaused
    {
        AssetRecord storage a = assets[assetId];
        if (a.status == AssetStatus.None) revert AssetNotFound();
        if (a.status != AssetStatus.Active) revert AssetLocked_();
        if (newH3 == bytes32(0)) revert EmptyH3();
        bytes32 prev = versionHead[assetId];
        versionHead[assetId] = newH3;
        // old H3 remains verifiable via event history
        emit AssetVersionAdded(assetId, newH3, prev);
    }

    // ── locks ────────────────────────────────────────────────
    function lockAsset(uint256 assetId) external onlyRole(LOCKER_ROLE) {
        AssetRecord storage a = assets[assetId];
        if (a.status != AssetStatus.Active) revert AssetNotFound();
        a.status = AssetStatus.Locked;
        emit AssetLocked(assetId, msg.sender);
    }

    function unlockAsset(uint256 assetId) external onlyRole(LOCKER_ROLE) {
        AssetRecord storage a = assets[assetId];
        if (a.status != AssetStatus.Locked) revert AssetNotFound();
        a.status = AssetStatus.Active;
        emit AssetUnlocked(assetId, msg.sender);
    }

    // ── attestations ─────────────────────────────────────────
    function attest(uint256 assetId, bytes32 h1, bytes32 saltHash)
        external onlyRole(ATTESTER_ROLE)
    {
        if (assets[assetId].status == AssetStatus.None) revert AssetNotFound();
        emit AttestationAdded(assetId, msg.sender, h1, saltHash);
    }

    // ── views ────────────────────────────────────────────────
    function sensitivityOf(uint256 assetId) external view returns (uint8) {
        return assets[assetId].sensitivity;
    }

    function lockedOf(uint256 assetId) external view returns (bool) {
        return assets[assetId].status == AssetStatus.Locked;
    }

    function ownerOfAsset(uint256 assetId) external view returns (address) {
        return assets[assetId].ownerDid;
    }

    function assetExists(uint256 assetId) external view returns (bool) {
        return assets[assetId].status != AssetStatus.None;
    }

    // ── pause ────────────────────────────────────────────────
    function pause() external onlyRole(DEFAULT_ADMIN_ROLE) { _pause(); }
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) { _unpause(); }
}
