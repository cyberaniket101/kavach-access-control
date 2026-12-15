// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @notice Minimal interfaces consumed by AssetNFT.
interface IAssetRegistry {
    function assetExists(uint256 assetId) external view returns (bool);
    function sensitivityOf(uint256 assetId) external view returns (uint8);
    function lockedOf(uint256 assetId) external view returns (bool);
}

interface IKavachDIDRegistry {
    enum IdentityStatus { Provisioned, Active, Suspended, Revoked, Locked }
    enum WalletTier { None, Operational, Escalation, Recovery, Custodian }
    function statusOf(address anchor) external view returns (IdentityStatus);
    function isWalletTier(address wallet, address anchor, WalletTier tier) external view returns (bool);
    function custodianOf(address anchor) external view returns (address);
}
