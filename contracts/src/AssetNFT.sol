// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {IAssetRegistry, IKavachDIDRegistry} from "./IKavachInterfaces.sol";

/// @title AssetNFT — KAVACH ERC-721 with soulbound mode and contract-enforced dual control (S3+)
/// @notice Invariants: soulbound never transfers; S3+ transfers only via dual-control path;
///         every transfer requires ACTIVE identity and unlocked asset.
contract AssetNFT is ERC721, EIP712, Pausable, AccessControl {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");

    IAssetRegistry public immutable assetRegistry;
    IKavachDIDRegistry public immutable didRegistry;

    mapping(uint256 => bool) public isSoulbound;
    mapping(uint256 => bool) public isDualControl;         // sensitivity ≥ 3
    mapping(bytes32 => bool) public usedIntents;           // replay protection
    uint256 public s4Timelock = 24 hours;
    mapping(bytes32 => uint256) public intentExecutableAt; // intentId → earliest exec time

    event TransferIntentSigned(bytes32 indexed intentId, uint256 indexed assetId, address from, address to);
    event TransferExecuted(bytes32 indexed intentId, uint256 indexed assetId, address from, address to);
    event STimelockUpdated(uint256 newValue);

    error NotSoulbound();
    error DualControlRequired();
    error NotDualControl();
    error Soulbound_();
    error Expired();
    error Replay();
    error BadSig();
    error HolderNotEscalation();
    error CustodianMismatch();
    error S4Timelock();
    error NotMinter();
    error InactiveIdentity();
    error AssetLocked_();
    error EmptyAddress();

    bytes32 private constant TRANSFER_INTENT_TYPEHASH = keccak256(
        "TransferIntent(uint256 assetId,address from,address to,uint256 nonce,uint256 deadline)"
    );

    constructor(address _assetRegistry, address _didRegistry)
        ERC721("KAVACH Asset", "KVCH")
        EIP712("KAVACH-AssetNFT", "1")
    {
        assetRegistry = IAssetRegistry(_assetRegistry);
        didRegistry = IKavachDIDRegistry(_didRegistry);
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(MINTER_ROLE, msg.sender);
    }

    // ── mint ─────────────────────────────────────────────────
    function mint(uint256 assetId, address to, bool soulbound)
        external onlyRole(MINTER_ROLE) whenNotPaused
    {
        if (to == address(0)) revert EmptyAddress();
        if (!assetRegistry.assetExists(assetId)) revert NotMinter(); // asset must be registered first
        _safeMint(to, assetId);
        isSoulbound[assetId] = soulbound;
        isDualControl[assetId] = assetRegistry.sensitivityOf(assetId) >= 3;
    }

    // ── transfers: S1/S2 standard path ───────────────────────
    // OZ 5.x: transfer checks centralized in _update hook below.

    // ── transfers: S3+ dual-control path ─────────────────────
    /// @notice S4 assets: register the intent to open the 24h execution window.
    ///         (Separate non-reverting function — a revert would discard the schedule.)
    function scheduleS4Transfer(
        uint256 assetId, address from, address to, uint256 nonce, uint256 deadline,
        bytes calldata holderSig, bytes calldata custodianSig
    ) external whenNotPaused {
        if (!isDualControl[assetId] || isSoulbound[assetId]) revert NotDualControl();
        if (assetRegistry.sensitivityOf(assetId) != 4) revert NotDualControl();
        require(block.timestamp <= deadline, "KAV: deadline");
        _checkTransferState(from, assetId);

        bytes32 intentId = keccak256(abi.encode(assetId, from, to, nonce, deadline));
        if (usedIntents[intentId]) revert Replay();
        bytes32 digest = _hashTypedDataV4(
            keccak256(abi.encode(TRANSFER_INTENT_TYPEHASH, assetId, from, to, nonce, deadline))
        );
        address holderAddr = ECDSA.recover(digest, holderSig);
        if (!didRegistry.isWalletTier(holderAddr, from, IKavachDIDRegistry.WalletTier.Escalation))
            revert HolderNotEscalation();
        address custAddr = ECDSA.recover(digest, custodianSig);
        if (didRegistry.custodianOf(from) != custAddr) revert CustodianMismatch();

        intentExecutableAt[intentId] = block.timestamp + s4Timelock;
        emit TransferIntentSigned(intentId, assetId, from, to);
    }

    /// @param holderSig signature from holder's ESCALATION-tier wallet
    /// @param custodianSig signature from the identity's registered custodian
    function executeDualControlTransfer(
        uint256 assetId, address from, address to,
        uint256 nonce, uint256 deadline,
        bytes calldata holderSig, bytes calldata custodianSig
    ) external whenNotPaused {
        if (!isDualControl[assetId] || isSoulbound[assetId]) revert NotDualControl();
        if (to == address(0)) revert EmptyAddress();
        if (block.timestamp > deadline) revert Expired();
        _checkTransferState(from, assetId);

        bytes32 intentId = keccak256(abi.encode(assetId, from, to, nonce, deadline));
        if (usedIntents[intentId]) revert Replay();
        bytes32 digest = _hashTypedDataV4(
            keccak256(abi.encode(TRANSFER_INTENT_TYPEHASH, assetId, from, to, nonce, deadline))
        );

        address holderAddr = ECDSA.recover(digest, holderSig);
        if (!didRegistry.isWalletTier(holderAddr, from, IKavachDIDRegistry.WalletTier.Escalation))
            revert HolderNotEscalation();
        address custAddr = ECDSA.recover(digest, custodianSig);
        if (didRegistry.custodianOf(from) != custAddr) revert CustodianMismatch();

        // S4: 24h execution delay — must have been scheduled via scheduleS4Transfer
        if (assetRegistry.sensitivityOf(assetId) == 4) {
            uint256 execAt = intentExecutableAt[intentId];
            if (execAt == 0 || block.timestamp < execAt) revert S4Timelock();
        }

        usedIntents[intentId] = true;
        // Signature verification above IS the authorization (holder + custodian);
        // bypass ERC-721 approval via direct _update with auth=address(0).
        _inDualControl = true;
        _update(to, assetId, address(0));
        _inDualControl = false;
        emit TransferExecuted(intentId, assetId, from, to);
    }

    // ── internal ─────────────────────────────────────────────
    /// @dev OZ 5.x central hook: ALL transfer paths (direct, safe, dual-control internal call)
    ///      pass through here. Soulbound always reverts; dual-control assets revert unless
    ///      the call originates from executeDualControlTransfer (flagged via _inDualControl).
    bool private _inDualControl;

    function _update(address to, uint256 assetId, address auth)
        internal override
        returns (address)
    {
        address from = _ownerOf(assetId);
        bool isMint = from == address(0);
        bool isBurn = to == address(0);
        if (!_inDualControl && !isMint && !isBurn) {
            if (isSoulbound[assetId]) revert Soulbound_();
            if (isDualControl[assetId]) revert DualControlRequired();
            _checkTransferState(from, assetId);
        }
        return super._update(to, assetId, auth);
    }

    function _checkTransferState(address from, uint256 assetId) internal view {
        if (didRegistry.statusOf(from) != IKavachDIDRegistry.IdentityStatus.Active)
            revert InactiveIdentity();
        if (assetRegistry.lockedOf(assetId)) revert AssetLocked_();
    }

    // ── admin ────────────────────────────────────────────────
    function setS4Timelock(uint256 v) external onlyRole(DEFAULT_ADMIN_ROLE) {
        s4Timelock = v;
        emit STimelockUpdated(v);
    }

    /// @dev Exposed for tests/SDK: EIP-712 digest of a transfer intent.
    function hashTypedDataV4External(bytes32 structHash) external view returns (bytes32) {
        return _hashTypedDataV4(structHash);
    }

    function pause() external onlyRole(DEFAULT_ADMIN_ROLE) { _pause(); }
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) { _unpause(); }

    // ERC721 + AccessControl both define supportsInterface
    function supportsInterface(bytes4 interfaceId)
        public view override(ERC721, AccessControl) returns (bool)
    {
        return super.supportsInterface(interfaceId);
    }
}
