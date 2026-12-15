// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {DIDRegistry} from "../src/DIDRegistry.sol";
import {AssetRegistry} from "../src/AssetRegistry.sol";
import {AssetNFT} from "../src/AssetNFT.sol";

/// @notice Tests the crown-jewel invariants: dual-control cannot be bypassed,
///         soulbound never transfers, locked/inactive states freeze transfers.
contract AssetNFTTest is Test {
    DIDRegistry public didReg;
    AssetRegistry public assetReg;
    AssetNFT public nft;

    uint256 constant HOLDER_PK = 0xB01D;      // holder's ESCALATION wallet key
    uint256 constant OP_PK = 0x0FA1;          // holder's OPERATIONAL wallet key
    uint256 constant CUST_PK = 0xC057;        // custodian key
    address holder;
    address holderOp;
    address custodian;
    address attacker = makeAddr("attacker");
    address receiver = makeAddr("receiver");

    function setUp() public {
        holder = vm.addr(HOLDER_PK);
        holderOp = vm.addr(OP_PK);
        custodian = vm.addr(CUST_PK);

        didReg = new DIDRegistry();
        assetReg = new AssetRegistry(address(didReg));
        nft = new AssetNFT(address(assetReg), address(didReg));

        // register identity: anchor = holderOp (operational), custodian attached
        address[] memory rk = new address[](3);
        rk[0] = makeAddr("rec1"); rk[1] = makeAddr("rec2"); rk[2] = makeAddr("rec3");
        didReg.registerIdentity(holderOp, 1, rk, custodian);
        didReg.activate(holderOp);
        // register escalation wallet for holder
        didReg.addWallet(holderOp, holder, DIDRegistry.WalletTier.Escalation);

        // NOTE: asset owner is the identity anchor (holderOp); the NFT holder must be
        // the anchor too. Mint S3 asset to holderOp.
        _registerAsset(1, 3, false);   // S3 transferable (dual-control)
        _registerAsset(2, 1, false);   // S1 transferable (single-sig)
        _registerAsset(3, 5, true);    // S5 soulbound cert
        nft.mint(1, holderOp, false);
        nft.mint(2, holderOp, false);
        nft.mint(3, holderOp, true);
    }

    function _registerAsset(uint256 id, uint8 sens, bool) internal {
        bytes32 h3 = keccak256(abi.encodePacked("asset", id));
        assetReg.registerAsset(id, h3, bytes32(uint256(id)), 0, sens, 1, 0, holderOp);
    }

    function _intentDigest(uint256 assetId, address from, address to, uint256 nonce, uint256 deadline)
        internal view returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(
            keccak256("TransferIntent(uint256 assetId,address from,address to,uint256 nonce,uint256 deadline)"),
            assetId, from, to, nonce, deadline));
        return nft.hashTypedDataV4External(structHash);
    }

    // ── INVARIANT 1: S3 transfer via standard path ALWAYS reverts ──
    function test_S3StandardTransferReverts() public {
        vm.prank(holderOp);
        vm.expectRevert(AssetNFT.DualControlRequired.selector);
        nft.transferFrom(holderOp, receiver, 1);
    }

    function test_S3SafeTransferReverts() public {
        vm.prank(holderOp);
        vm.expectRevert(AssetNFT.DualControlRequired.selector);
        nft.safeTransferFrom(holderOp, receiver, 1);
    }

    // ── INVARIANT 2: soulbound NEVER transfers (any path) ──
    function test_SoulboundNeverTransfers() public {
        vm.prank(holderOp);
        vm.expectRevert(AssetNFT.Soulbound_.selector);
        nft.transferFrom(holderOp, receiver, 3);

        // dual-control path also refuses soulbound
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _intentDigest(3, holderOp, receiver, 0, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(HOLDER_PK, digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(CUST_PK, digest);
        vm.expectRevert(AssetNFT.NotDualControl.selector);
        nft.executeDualControlTransfer(3, holderOp, receiver, 0, deadline,
            abi.encodePacked(r, s, v), abi.encodePacked(r2, s2, v2));
    }

    // ── S1 single-sig works when identity ACTIVE ──
    function test_S1TransferSucceeds() public {
        vm.prank(holderOp);
        nft.transferFrom(holderOp, receiver, 2);
        assertEq(nft.ownerOf(2), receiver);
    }

    // ── S1 transfer blocked when identity suspended ──
    function test_S1TransferBlockedWhenSuspended() public {
        didReg.suspend(holderOp);
        vm.prank(holderOp);
        vm.expectRevert(AssetNFT.InactiveIdentity.selector);
        nft.transferFrom(holderOp, receiver, 2);
    }

    // ── DUAL CONTROL: full happy path for S3 ──
    function test_S3DualControlHappyPath() public {
        uint256 nonce = 0;
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _intentDigest(1, holderOp, receiver, nonce, deadline);
        (uint8 vh, bytes32 rh, bytes32 sh) = vm.sign(HOLDER_PK, digest);
        (uint8 vc, bytes32 rc, bytes32 sc) = vm.sign(CUST_PK, digest);
        nft.executeDualControlTransfer(1, holderOp, receiver, nonce, deadline,
            abi.encodePacked(rh, sh, vh), abi.encodePacked(rc, sc, vc));
        assertEq(nft.ownerOf(1), receiver);
    }

    // ── DUAL CONTROL: operational-wallet sig is rejected (tier enforcement) ──
    function test_DualControlRejectsOperationalSig() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _intentDigest(1, holderOp, receiver, 0, deadline);
        (uint8 vo, bytes32 ro, bytes32 so) = vm.sign(OP_PK, digest); // operational, not escalation
        (uint8 vc, bytes32 rc, bytes32 sc) = vm.sign(CUST_PK, digest);
        vm.expectRevert(AssetNFT.HolderNotEscalation.selector);
        nft.executeDualControlTransfer(1, holderOp, receiver, 0, deadline,
            abi.encodePacked(ro, so, vo), abi.encodePacked(rc, sc, vc));
    }

    // ── DUAL CONTROL: wrong custodian rejected ──
    function test_DualControlRejectsWrongCustodian() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _intentDigest(1, holderOp, receiver, 0, deadline);
        (uint8 vh, bytes32 rh, bytes32 sh) = vm.sign(HOLDER_PK, digest);
        (uint8 va, bytes32 ra, bytes32 sa) = vm.sign(0xA77AC7, digest); // attacker as custodian
        vm.expectRevert(AssetNFT.CustodianMismatch.selector);
        nft.executeDualControlTransfer(1, holderOp, receiver, 0, deadline,
            abi.encodePacked(rh, sh, vh), abi.encodePacked(ra, sa, va));
    }

    // ── DUAL CONTROL: replay protection ──
    function test_DualControlReplayBlocked() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _intentDigest(1, holderOp, receiver, 0, deadline);
        (uint8 vh, bytes32 rh, bytes32 sh) = vm.sign(HOLDER_PK, digest);
        (uint8 vc, bytes32 rc, bytes32 sc) = vm.sign(CUST_PK, digest);
        nft.executeDualControlTransfer(1, holderOp, receiver, 0, deadline,
            abi.encodePacked(rh, sh, vh), abi.encodePacked(rc, sc, vc));
        // replay same intent → asset already moved; owner is receiver now; must revert (replay or auth)
        vm.expectRevert();
        nft.executeDualControlTransfer(1, holderOp, receiver, 0, deadline,
            abi.encodePacked(rh, sh, vh), abi.encodePacked(rc, sc, vc));
    }

    // ── DUAL CONTROL: expired deadline rejected ──
    function test_DualControlExpiredRejected() public {
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = _intentDigest(1, holderOp, receiver, 0, deadline);
        (uint8 vh, bytes32 rh, bytes32 sh) = vm.sign(HOLDER_PK, digest);
        (uint8 vc, bytes32 rc, bytes32 sc) = vm.sign(CUST_PK, digest);
        vm.warp(block.timestamp + 2 hours);
        vm.expectRevert(AssetNFT.Expired.selector);
        nft.executeDualControlTransfer(1, holderOp, receiver, 0, deadline,
            abi.encodePacked(rh, sh, vh), abi.encodePacked(rc, sc, vc));
    }

    // ── locked asset frozen ──
    function test_LockedAssetFrozen() public {
        assetReg.lockAsset(2);
        vm.prank(holderOp);
        vm.expectRevert(AssetNFT.AssetLocked_.selector);
        nft.transferFrom(holderOp, receiver, 2);
    }

    // ── attacker with no sigs cannot move S3 ──
    function test_AttackerCannotForgeTransfer() public {
        vm.prank(attacker);
        vm.expectRevert(AssetNFT.DualControlRequired.selector);
        nft.transferFrom(holderOp, receiver, 1);
    }
}
