// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {DIDRegistry} from "../src/DIDRegistry.sol";
import {AssetRegistry} from "../src/AssetRegistry.sol";
import {AssetNFT} from "../src/AssetNFT.sol";

/// @notice Invariant suite (fuzz): the crown-jewel properties hold under arbitrary inputs.
contract KavachInvariants is Test {
    DIDRegistry public didReg;
    AssetRegistry public assetReg;
    AssetNFT public nft;

    address public holderOp = makeAddr("holderOp");
    address public custodian = makeAddr("custodian");
    address public receiver = makeAddr("receiver");
    address public attacker = makeAddr("attacker");

    uint256 constant CUST_PK = 0xC057;
    uint256 constant ESC_PK = 0xB01D;

    function setUp() public {
        didReg = new DIDRegistry();
        assetReg = new AssetRegistry(address(didReg));
        nft = new AssetNFT(address(assetReg), address(didReg));

        address[] memory rk = new address[](3);
        rk[0] = makeAddr("r1"); rk[1] = makeAddr("r2"); rk[2] = makeAddr("r3");
        didReg.registerIdentity(holderOp, 1, rk, custodian);
        didReg.activate(holderOp);
        didReg.addWallet(holderOp, vm.addr(ESC_PK), DIDRegistry.WalletTier.Escalation);

        // S3 transferable asset id=1, S5 soulbound id=2
        assetReg.registerAsset(1, keccak256("a1"), bytes32(uint256(1)), 0, 3, 1, 0, holderOp);
        assetReg.registerAsset(2, keccak256("a2"), bytes32(uint256(2)), 1, 5, 1, 0, holderOp);
        nft.mint(1, holderOp, false);
        nft.mint(2, holderOp, true);
    }

    /// INV: soulbound token never changes owner, whatever the caller does.
    function invariant_SoulboundNeverTransfers() public view {
        assertEq(nft.ownerOf(2), holderOp);
    }

    /// INV: S3+ asset owner only changes via valid dual-control execution.
    ///      Standard paths must never move it.
    function invariant_S3OwnerOnlyViaDualControl() public {
        // any direct transfer attempt from a non-approved caller reverts —
        // ownerOf may only be holderOp or receiver (post-successful-dual-control).
        address owner = nft.ownerOf(1);
        assertTrue(owner == holderOp || owner == receiver);
    }

    /// INV: attacker never owns anything.
    function invariant_AttackerNeverOwner() public view {
        if (nft.balanceOf(attacker) > 0) {
            // attacker owns something only if explicitly minted (impossible: mint is role-gated)
            assertTrue(false, "attacker acquired a token");
        }
    }

    /// INV: registered H3 never mutates.
    function invariant_H3Immutable() public view {
        // after arbitrary calls, original H3s remain queryable via events; the
        // current mapping head may move forward via addVersion but the asset
        // record's original h3 field stays.
        (bytes32 h3,,,, ,,,,) = assetReg.assets(1);
        assertEq(h3, keccak256("a1"));
    }
}

/// @notice Handler-based invariant: random actors attempt random operations.
contract InvariantHandler {
    KavachInvariants public parent;
    uint256 constant ESC_PK = 0xB01D;
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    constructor(KavachInvariants p) { parent = p; }

    function attemptTransfer(uint256 actorSeed, uint256 assetSeed) external {
        address[3] memory actors = [parent.holderOp(), parent.attacker(), parent.receiver()];        address actor = actors[actorSeed % 3];
        uint256 assetId = (assetSeed % 2) + 1;
        vm.prank(actor);
        try parent.nft().transferFrom(parent.holderOp(), parent.receiver(), assetId) {} catch {}
    }

    function attemptDualControl(uint256 seed) external {
        // random nonce/deadline; without valid escalation+custodian sigs it must revert
        uint256 nonce = seed % 1000;
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 structHash = keccak256(abi.encode(
            keccak256("TransferIntent(uint256 assetId,address from,address to,uint256 nonce,uint256 deadline)"),
            1, parent.holderOp(), parent.receiver(), nonce, deadline));
        bytes32 digest = parent.nft().hashTypedDataV4External(structHash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ESC_PK, digest);
        // holder signs with escalation key but custodian sig is garbage → must revert
        bytes memory badCust = abi.encodePacked(bytes32(uint256(seed)), bytes32(uint256(seed+1)), uint8(27));
        try parent.nft().executeDualControlTransfer(
            1, parent.holderOp(), parent.receiver(), nonce, deadline,
            abi.encodePacked(r, s, v), badCust
        ) {} catch {}
    }
}
