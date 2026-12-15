// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @notice Minimal interface consumed by AssetRegistry (avoids full import coupling).
interface IDIDRegistry {
    enum IdentityStatus { Provisioned, Active, Suspended, Revoked, Locked }
    function statusOf(address anchor) external view returns (IdentityStatus);
}
