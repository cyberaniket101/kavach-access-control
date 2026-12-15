// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/// @title DIDRegistry — KAVACH identity anchors, wallet tiers, lifecycle, recovery
/// @notice Identifier-registry model: chain stores anchors/keys/status only. Never PII.
contract DIDRegistry is AccessControl, EIP712, Pausable {
    // ── roles ────────────────────────────────────────────────
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");
    bytes32 public constant SUSPENDER_ROLE = keccak256("SUSPENDER_ROLE");
    bytes32 public constant GOVERNANCE_ROLE = keccak256("GOVERNANCE_ROLE");

    // ── types ────────────────────────────────────────────────
    enum IdentityStatus { Provisioned, Active, Suspended, Revoked, Locked }
    enum WalletTier { None, Operational, Escalation, Recovery, Custodian }

    struct DIDRecord {
        IdentityStatus status;
        address controller;        // current anchor key address
        uint8   recoveryThreshold; // e.g. 2 of 3
        address custodian;         // address(0) = none
        bool    exists;
        uint64  createdAt;
        uint64  statusChangedAt;
    }

    // ── state ────────────────────────────────────────────────
    mapping(address => DIDRecord) public dids;                 // anchor → record
    mapping(address => address) public controllerOf;           // any-tier wallet → anchor
    mapping(address => WalletTier) public walletTier;          // wallet → tier
    mapping(address => address[]) private _recoveryKeysOf;     // anchor → recovery keys
    mapping(address => uint256) public recoveryNonces;         // anchor → nonce (replay guard)
    mapping(bytes32 => uint256) public recoveryExecutesAt;      // txHash → unlock time
    uint256 public recoveryTimelock = 24 hours;
    uint256 public privilegedRecoveryTimelock = 48 hours;

    // ── events (audit roots — NO PII) ────────────────────────
    event IdentityRegistered(address indexed anchor, uint256 indexed sbuId, address custodian);
    event IdentityActivated(address indexed anchor, address indexed by);
    event IdentitySuspended(address indexed anchor, address indexed by);
    event IdentityRevoked(address indexed anchor, address indexed by);
    event WalletAdded(address indexed anchor, address wallet, WalletTier tier);
    event WalletRevoked(address indexed anchor, address wallet);
    event RecoveryInitiated(bytes32 indexed txHash, address indexed anchor, address newKey);
    event RecoveryExecuted(bytes32 indexed txHash, address indexed anchor, address newKey);
    event RecoveryTimelocksUpdated(uint256 normal, uint256 privileged);

    bytes32 public constant RECOVERY_TYPEHASH =
        keccak256("Recovery(address didAnchor,address newKey,uint256 nonce,uint256 deadline)");

    // ── errors ───────────────────────────────────────────────
    error NotRegistered();
    error AlreadyRegistered();
    error BadStatus();
    error NotController();
    error NotRecoveryKey();
    error ThresholdNotMet();
    error Expired();
    error TimelockActive();
    error TimelockNotElapsed();
    error UnknownRecoveryTx();
    error BadTier();
    error NotWallet();

    // ── init ─────────────────────────────────────────────────
    constructor() EIP712("KAVACH-DIDRegistry", "1") {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(REGISTRAR_ROLE, msg.sender);
        _grantRole(SUSPENDER_ROLE, msg.sender);
        _grantRole(GOVERNANCE_ROLE, msg.sender);
    }

    // ── registration ─────────────────────────────────────────
    /// @param anchor operational wallet address (identity anchor)
    /// @param sbuId organization scope (kept as uint; maps off-chain)
    /// @param recoveryKeys exactly 3 recovery wallets for MVP (threshold 2)
    /// @param custodian institutional co-signer (address(0) for non-privileged roles)
    function registerIdentity(
        address anchor,
        uint256 sbuId,
        address[] calldata recoveryKeys,
        address custodian
    ) external onlyRole(REGISTRAR_ROLE) whenNotPaused {
        if (dids[anchor].exists) revert AlreadyRegistered();
        if (recoveryKeys.length < 2) revert BadTier();
        DIDRecord storage d = dids[anchor];
        d.status = IdentityStatus.Provisioned;
        d.controller = anchor;
        d.recoveryThreshold = 2;
        d.custodian = custodian;
        d.exists = true;
        d.createdAt = uint64(block.timestamp);
        d.statusChangedAt = uint64(block.timestamp);
        controllerOf[anchor] = anchor;
        walletTier[anchor] = WalletTier.Operational;
        for (uint256 i; i < recoveryKeys.length; ++i) {
            if (controllerOf[recoveryKeys[i]] != address(0)) revert BadTier();
            _recoveryKeysOf[anchor].push(recoveryKeys[i]);
            controllerOf[recoveryKeys[i]] = anchor;
            walletTier[recoveryKeys[i]] = WalletTier.Recovery;
        }
        emit IdentityRegistered(anchor, sbuId, custodian);
    }

    function activate(address anchor) external onlyRole(REGISTRAR_ROLE) {
        if (!dids[anchor].exists) revert NotRegistered();
        if (dids[anchor].status != IdentityStatus.Provisioned) revert BadStatus();
        dids[anchor].status = IdentityStatus.Active;
        dids[anchor].statusChangedAt = uint64(block.timestamp);
        emit IdentityActivated(anchor, msg.sender);
    }

    // ── lifecycle ────────────────────────────────────────────
    function suspend(address anchor) external onlyRole(SUSPENDER_ROLE) {
        if (!dids[anchor].exists) revert NotRegistered();
        if (dids[anchor].status != IdentityStatus.Active) revert BadStatus();
        dids[anchor].status = IdentityStatus.Suspended;
        dids[anchor].statusChangedAt = uint64(block.timestamp);
        emit IdentitySuspended(anchor, msg.sender);
    }

    function activateFromSuspension(address anchor) external onlyRole(SUSPENDER_ROLE) {
        if (!dids[anchor].exists) revert NotRegistered();
        if (dids[anchor].status != IdentityStatus.Suspended) revert BadStatus();
        dids[anchor].status = IdentityStatus.Active;
        dids[anchor].statusChangedAt = uint64(block.timestamp);
        emit IdentityActivated(anchor, msg.sender);
    }

    function revoke(address anchor) external onlyRole(SUSPENDER_ROLE) {
        if (!dids[anchor].exists) revert NotRegistered();
        if (dids[anchor].status == IdentityStatus.Revoked) revert BadStatus();
        dids[anchor].status = IdentityStatus.Revoked;
        dids[anchor].statusChangedAt = uint64(block.timestamp);
        emit IdentityRevoked(anchor, msg.sender);
    }

    // ── wallet tiers ─────────────────────────────────────────
    function addWallet(address anchor, address wallet, WalletTier tier)
        external onlyRole(GOVERNANCE_ROLE) whenNotPaused
    {
        if (!dids[anchor].exists) revert NotRegistered();
        if (tier == WalletTier.None || tier == WalletTier.Operational) revert BadTier();
        if (controllerOf[wallet] != address(0)) revert BadTier();
        controllerOf[wallet] = anchor;
        walletTier[wallet] = tier;
        emit WalletAdded(anchor, wallet, tier);
    }

    function revokeWallet(address anchor, address wallet)
        external onlyRole(GOVERNANCE_ROLE)
    {
        if (controllerOf[wallet] != anchor) revert NotWallet();
        delete controllerOf[wallet];
        delete walletTier[wallet];
        emit WalletRevoked(anchor, wallet);
    }

    // ── recovery (2-of-3 + timelock) ─────────────────────────
    function initiateRecovery(
        address anchor,
        address newKey,
        uint256 deadline,
        bytes[] calldata recoverySigs
    ) external whenNotPaused {
        DIDRecord storage d = dids[anchor];
        if (!d.exists) revert NotRegistered();
        if (block.timestamp > deadline) revert Expired();
        bytes32 digest = _hashTypedDataV4(
            keccak256(abi.encode(RECOVERY_TYPEHASH, anchor, newKey, recoveryNonces[anchor]++, deadline))
        );
        // Count DISTINCT recovery signers: the same signature (or two signatures from one
        // recovery key) must not satisfy the threshold on its own.
        uint256 valid;
        address[] memory seen = new address[](recoverySigs.length);
        for (uint256 i; i < recoverySigs.length; ++i) {
            address signer = ECDSA.recover(digest, recoverySigs[i]);
            if (walletTier[signer] != WalletTier.Recovery || controllerOf[signer] != anchor) continue;
            bool duplicate;
            for (uint256 j; j < valid; ++j) {
                if (seen[j] == signer) { duplicate = true; break; }
            }
            if (!duplicate) seen[valid++] = signer;
        }
        if (valid < d.recoveryThreshold) revert ThresholdNotMet();
        bytes32 txHash = keccak256(abi.encode(anchor, newKey, deadline, recoveryNonces[anchor]));
        recoveryExecutesAt[txHash] = block.timestamp +
            (d.custodian != address(0) ? privilegedRecoveryTimelock : recoveryTimelock);
        emit RecoveryInitiated(txHash, anchor, newKey);
    }

    function executeRecovery(address anchor, address newKey, uint256 deadline, uint256 nonceUsed) external whenNotPaused {
        DIDRecord storage d = dids[anchor];
        if (!d.exists) revert NotRegistered();
        bytes32 txHash = keccak256(abi.encode(anchor, newKey, deadline, nonceUsed));
        uint256 unlockAt = recoveryExecutesAt[txHash];
        if (unlockAt == 0) revert UnknownRecoveryTx();
        if (block.timestamp < unlockAt) revert TimelockNotElapsed();
        // revoke old controller wallet
        delete controllerOf[d.controller];
        delete walletTier[d.controller];
        // bind new key
        d.controller = newKey;
        controllerOf[newKey] = anchor;
        walletTier[newKey] = WalletTier.Operational;
        delete recoveryExecutesAt[txHash];
        emit RecoveryExecuted(txHash, anchor, newKey);
    }

    // ── views ────────────────────────────────────────────────
    function statusOf(address anchor) external view returns (IdentityStatus) {
        return dids[anchor].status;
    }

    /// @dev Exposed for tests/SDK: EIP-712 digest of a recovery payload.
    function hashTypedDataV4External(bytes32 structHash) external view returns (bytes32) {
        return _hashTypedDataV4(structHash);
    }

    function isWalletTier(address wallet, address anchor, WalletTier tier)
        external view returns (bool)
    {
        return controllerOf[wallet] == anchor && walletTier[wallet] == tier;
    }

    function custodianOf(address anchor) external view returns (address) {
        return dids[anchor].custodian;
    }

    function recoveryKeysOf(address anchor) external view returns (address[] memory) {
        return _recoveryKeysOf[anchor];
    }

    // ── governance ───────────────────────────────────────────
    function setRecoveryTimelocks(uint256 normal, uint256 privileged)
        external onlyRole(GOVERNANCE_ROLE)
    {
        recoveryTimelock = normal;
        privilegedRecoveryTimelock = privileged;
        emit RecoveryTimelocksUpdated(normal, privileged);
    }

    function pause() external onlyRole(GOVERNANCE_ROLE) { _pause(); }
    function unpause() external onlyRole(GOVERNANCE_ROLE) { _unpause(); }
}
