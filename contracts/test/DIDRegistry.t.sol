// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {DIDRegistry} from "../src/DIDRegistry.sol";

contract DIDRegistryTest is Test {
    DIDRegistry public reg;
    address admin = makeAddr("admin");
    address anchor = makeAddr("anchor");
    uint256 constant PK1 = 0xA11CE;
    uint256 constant PK2 = 0xB0B;
    uint256 constant PK3 = 0xC0C;
    address r1;
    address r2;
    address r3;
    address custodian = makeAddr("custodian");

    function setUp() public {
        r1 = vm.addr(PK1);
        r2 = vm.addr(PK2);
        r3 = vm.addr(PK3);
        reg = new DIDRegistry(); // constructor run by test contract (admin = test contract)
        // admin is the test contract itself; roles already granted in constructor
        admin = address(this);
    }

    function _register(address a, address c) internal {
        address[] memory rk = new address[](3);
        rk[0] = r1; rk[1] = r2; rk[2] = r3;
        reg.registerIdentity(a, 1, rk, c);
        reg.activate(a);
    }

    function test_RegisterAndActivate() public {
        _register(anchor, address(0));
        assertEq(uint8(reg.statusOf(anchor)), uint8(DIDRegistry.IdentityStatus.Active));
        assertEq(reg.controllerOf(anchor), anchor);
        assertEq(uint8(reg.walletTier(anchor)), uint8(DIDRegistry.WalletTier.Operational));
    }

    function test_RevertWhen_DoubleRegister() public {
        _register(anchor, address(0));
        address[] memory rk = new address[](3);
        rk[0] = r1; rk[1] = r2; rk[2] = r3;
        vm.prank(admin);
        vm.expectRevert(DIDRegistry.AlreadyRegistered.selector);
        reg.registerIdentity(anchor, 1, rk, address(0));
    }

    function test_SuspendBlocksNothingButStatus() public {
        _register(anchor, address(0));
        vm.prank(admin);
        reg.suspend(anchor);
        assertEq(uint8(reg.statusOf(anchor)), uint8(DIDRegistry.IdentityStatus.Suspended));
    }

    function _recoveryDigest(address newKey, uint256 deadline, uint256 nonce)
        internal view returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(
            reg.RECOVERY_TYPEHASH(), anchor, newKey, nonce, deadline));
        return reg.hashTypedDataV4External(structHash);
    }

    function test_RecoveryThresholdEnforced() public {
        _register(anchor, address(0));
        address newKey = makeAddr("newKey");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _recoveryDigest(newKey, deadline, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(PK1, digest); // r1
        bytes[] memory sigs = new bytes[](1);
        sigs[0] = abi.encodePacked(r, s, v);
        vm.expectRevert(DIDRegistry.ThresholdNotMet.selector);
        reg.initiateRecovery(anchor, newKey, deadline, sigs);
    }

    function test_RecoveryWithTwoSigs() public {
        _register(anchor, address(0));
        address newKey = makeAddr("newKey");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _recoveryDigest(newKey, deadline, 0);
        (uint8 v1, bytes32 r1s, bytes32 s1) = vm.sign(PK1, digest);
        (uint8 v2, bytes32 r2s, bytes32 s2) = vm.sign(PK2, digest);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = abi.encodePacked(r1s, s1, v1);
        sigs[1] = abi.encodePacked(r2s, s2, v2);
        reg.initiateRecovery(anchor, newKey, deadline, sigs);
        // timelock (24h default) — warp past it
        vm.warp(block.timestamp + 25 hours);
        uint256 nonceUsed = 1; // incremented during initiate
        reg.executeRecovery(anchor, newKey, deadline, nonceUsed);
        assertEq(reg.controllerOf(newKey), anchor);
        assertEq(reg.controllerOf(anchor), address(0), "old key revoked");
    }

    function test_RecoveryTimelockEnforced() public {
        _register(anchor, address(0));
        address newKey = makeAddr("newKey");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _recoveryDigest(newKey, deadline, 0);
        (uint8 v1, bytes32 r1s, bytes32 s1) = vm.sign(PK1, digest);
        (uint8 v2, bytes32 r2s, bytes32 s2) = vm.sign(PK2, digest);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = abi.encodePacked(r1s, s1, v1);
        sigs[1] = abi.encodePacked(r2s, s2, v2);
        reg.initiateRecovery(anchor, newKey, deadline, sigs);
        vm.expectRevert(DIDRegistry.TimelockNotElapsed.selector);
        reg.executeRecovery(anchor, newKey, deadline, 1);
    }

    /// One recovery key submitting its signature twice must not reach the 2-of-3 threshold.
    function test_RevertWhen_SameRecoverySignatureRepeated() public {
        _register(anchor, address(0));
        address newKey = makeAddr("newKey");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _recoveryDigest(newKey, deadline, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(PK1, digest);
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = abi.encodePacked(r, s, v);
        sigs[1] = sigs[0];
        sigs[2] = sigs[0];
        vm.expectRevert(DIDRegistry.ThresholdNotMet.selector);
        reg.initiateRecovery(anchor, newKey, deadline, sigs);
    }

    /// Signatures from keys that are not recovery wallets of this identity do not count.
    function test_RevertWhen_SignersAreNotRecoveryWallets() public {
        _register(anchor, address(0));
        address newKey = makeAddr("newKey");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _recoveryDigest(newKey, deadline, 0);
        (uint8 v1, bytes32 r1s, bytes32 s1) = vm.sign(0xDEAD, digest);
        (uint8 v2, bytes32 r2s, bytes32 s2) = vm.sign(0xBEEF, digest);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = abi.encodePacked(r1s, s1, v1);
        sigs[1] = abi.encodePacked(r2s, s2, v2);
        vm.expectRevert(DIDRegistry.ThresholdNotMet.selector);
        reg.initiateRecovery(anchor, newKey, deadline, sigs);
    }

    /// A duplicate next to one other valid signer still counts as two distinct signers.
    function test_DuplicatePlusSecondSignerMeetsThreshold() public {
        _register(anchor, address(0));
        address newKey = makeAddr("newKey");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _recoveryDigest(newKey, deadline, 0);
        (uint8 v1, bytes32 r1s, bytes32 s1) = vm.sign(PK1, digest);
        (uint8 v2, bytes32 r2s, bytes32 s2) = vm.sign(PK2, digest);
        bytes[] memory sigs = new bytes[](3);
        sigs[0] = abi.encodePacked(r1s, s1, v1);
        sigs[1] = sigs[0];
        sigs[2] = abi.encodePacked(r2s, s2, v2);
        reg.initiateRecovery(anchor, newKey, deadline, sigs);
        assertEq(reg.recoveryNonces(anchor), 1);
    }

    /// Recovery replaces the key; it does not lift a suspension.
    function test_RecoveryDoesNotReactivateSuspendedIdentity() public {
        _register(anchor, address(0));
        reg.suspend(anchor);
        address newKey = makeAddr("newKey");
        uint256 deadline = block.timestamp + 30 hours;
        bytes32 digest = _recoveryDigest(newKey, deadline, 0);
        (uint8 v1, bytes32 r1s, bytes32 s1) = vm.sign(PK1, digest);
        (uint8 v2, bytes32 r2s, bytes32 s2) = vm.sign(PK3, digest);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = abi.encodePacked(r1s, s1, v1);
        sigs[1] = abi.encodePacked(r2s, s2, v2);
        reg.initiateRecovery(anchor, newKey, deadline, sigs);
        vm.warp(block.timestamp + 25 hours);
        reg.executeRecovery(anchor, newKey, deadline, 1);
        assertEq(uint8(reg.statusOf(anchor)), uint8(DIDRegistry.IdentityStatus.Suspended));
        reg.activateFromSuspension(anchor);
        assertEq(uint8(reg.statusOf(anchor)), uint8(DIDRegistry.IdentityStatus.Active));
    }
}
