// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ScopedAccessControl as SAC} from "../src/ScopedAccessControl.sol";

contract ScopedAccessControlTest is Test {
    SAC public sac;

    address gov = address(this);          // DEFAULT_ADMIN + GRANTER (governance)
    address sbuAdmin = makeAddr("sbuAdmin");   // SbuAdmin of SBU 1
    address pm = makeAddr("pm");               // ProjectManager of SBU 1 / project 7
    address eng = makeAddr("eng");
    address outsider = makeAddr("outsider");

    uint128 constant SBU = 1;
    uint128 constant OTHER_SBU = 2;
    uint128 constant PROJECT = 7;
    uint128 constant OTHER_PROJECT = 8;
    bytes32 GRANTER;      // cached: reading them after vm.prank would consume the prank
    bytes32 ADMIN;

    function setUp() public {
        sac = new SAC();
        GRANTER = sac.GRANTER_ROLE();
        ADMIN = sac.DEFAULT_ADMIN_ROLE();
        // scoped grantors hold GRANTER_ROLE but not DEFAULT_ADMIN_ROLE
        sac.grantRole(sac.GRANTER_ROLE(), sbuAdmin);
        sac.grantRole(sac.GRANTER_ROLE(), pm);
        sac.grantRoleScoped(sbuAdmin, SAC.Role.SbuAdmin, SBU, 0, 0);
        sac.grantRoleScoped(pm, SAC.Role.ProjectManager, SBU, PROJECT, 0);
    }

    // ── access to the grant function ─────────────────────────
    function test_RevertWhen_CallerLacksGranterRole() public {
        vm.prank(outsider);
        vm.expectRevert(abi.encodeWithSelector(
            IAccessControl.AccessControlUnauthorizedAccount.selector, outsider, GRANTER));
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
    }

    function test_RevertWhen_PrivilegedRolesRequested() public {
        // refused for every caller, governance included
        vm.expectRevert(SAC.BadRole.selector);
        sac.grantRoleScoped(eng, SAC.Role.None, SBU, 0, 0);
        vm.expectRevert(SAC.BadRole.selector);
        sac.grantRoleScoped(eng, SAC.Role.SuperAdmin, SBU, 0, 0);
        vm.expectRevert(SAC.BadRole.selector);
        sac.grantRoleScoped(eng, SAC.Role.SecurityOfficer, SBU, 0, 0);
    }

    // ── query semantics ──────────────────────────────────────
    function test_GovernanceGrantAndQuery() public {
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
        assertTrue(sac.hasRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT));
        assertFalse(sac.hasRoleScoped(eng, SAC.Role.Engineer, SBU, OTHER_PROJECT));
        assertFalse(sac.hasRoleScoped(eng, SAC.Role.Engineer, OTHER_SBU, PROJECT));
        assertFalse(sac.hasRoleScoped(eng, SAC.Role.QA, SBU, PROJECT));
        assertEq(sac.grantCount(eng), 1);
        SAC.Grant[] memory gs = sac.grantsOf(eng);
        assertEq(gs.length, 1);
        assertEq(gs[0].grantedBy, gov);
    }

    function test_SbuWideGrantCoversEveryProjectInThatSbuOnly() public {
        sac.grantRoleScoped(eng, SAC.Role.Auditor, SBU, 0, 0);
        assertTrue(sac.hasRoleScoped(eng, SAC.Role.Auditor, SBU, PROJECT));
        assertTrue(sac.hasRoleScoped(eng, SAC.Role.Auditor, SBU, OTHER_PROJECT));
        assertFalse(sac.hasRoleScoped(eng, SAC.Role.Auditor, OTHER_SBU, PROJECT));
    }

    function test_ExpiryBoundary() public {
        uint64 exp = uint64(block.timestamp + 1 days);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, exp);
        assertTrue(sac.hasRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT));
        vm.warp(exp);                       // still valid at the expiry second
        assertTrue(sac.hasRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT));
        vm.warp(exp + 1);
        assertFalse(sac.hasRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT));
    }

    // ── scope containment for an SBU admin ───────────────────
    function test_SbuAdminGrantsInsideOwnSbu() public {
        vm.startPrank(sbuAdmin);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
        sac.grantRoleScoped(eng, SAC.Role.QA, SBU, 0, 0);
        sac.grantRoleScoped(eng, SAC.Role.Auditor, SBU, OTHER_PROJECT, 0);
        sac.grantRoleScoped(eng, SAC.Role.ProjectManager, SBU, OTHER_PROJECT, 0);
        vm.stopPrank();
        assertEq(sac.grantCount(eng), 4);
    }

    function test_RevertWhen_SbuAdminGrantsOutsideOwnSbu() public {
        vm.prank(sbuAdmin);
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, OTHER_SBU, PROJECT, 0);
    }

    function test_RevertWhen_SbuAdminMintsSbuAdmin() public {
        vm.prank(sbuAdmin);
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.grantRoleScoped(eng, SAC.Role.SbuAdmin, SBU, 0, 0);
    }

    function test_RevertWhen_SbuAdminGrantsSbuWideProjectManager() public {
        vm.prank(sbuAdmin);
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.grantRoleScoped(eng, SAC.Role.ProjectManager, SBU, 0, 0);
    }

    // ── scope containment for a project manager ──────────────
    function test_ProjectManagerGrantsEngineerInOwnProject() public {
        vm.prank(pm);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
        assertTrue(sac.hasRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT));
    }

    function test_RevertWhen_ProjectManagerGrantsOtherRoles() public {
        SAC.Role[4] memory roles = [SAC.Role.ProjectManager, SAC.Role.QA, SAC.Role.Auditor, SAC.Role.SbuAdmin];
        for (uint256 i; i < roles.length; ++i) {
            vm.prank(pm);
            vm.expectRevert(SAC.ExceededGrantorScope.selector);
            sac.grantRoleScoped(eng, roles[i], SBU, PROJECT, 0);
        }
    }

    function test_RevertWhen_ProjectManagerGrantsOutsideOwnProject() public {
        vm.startPrank(pm);
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, OTHER_PROJECT, 0);
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, 0, 0);          // SBU-wide
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, OTHER_SBU, PROJECT, 0);
        vm.stopPrank();
    }

    function test_RevertWhen_GranterRoleHolderHasNoScopedGrant() public {
        sac.grantRole(sac.GRANTER_ROLE(), outsider);
        vm.prank(outsider);
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
    }

    // ── a grantor's authority ends with its own grant ────────
    function test_ExpiredGrantorCannotGrant() public {
        address tempAdmin = makeAddr("tempAdmin");
        sac.grantRole(sac.GRANTER_ROLE(), tempAdmin);
        uint64 exp = uint64(block.timestamp + 1 hours);
        sac.grantRoleScoped(tempAdmin, SAC.Role.SbuAdmin, SBU, 0, exp);

        vm.prank(tempAdmin);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);

        vm.warp(exp + 1);
        vm.prank(tempAdmin);
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.grantRoleScoped(eng, SAC.Role.QA, SBU, PROJECT, 0);
    }

    function test_RevokedGrantorCannotGrant() public {
        sac.revokeGrant(sbuAdmin, 0);
        vm.prank(sbuAdmin);
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
    }

    // ── revocation ───────────────────────────────────────────
    function test_RevokeRemovesRoleAndCannotRepeat() public {
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
        sac.revokeGrant(eng, 0);
        assertFalse(sac.hasRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT));
        vm.expectRevert(SAC.GrantNotFound.selector);
        sac.revokeGrant(eng, 0);
    }

    function test_RevertWhen_RevokeIndexOutOfRange() public {
        vm.expectRevert(SAC.GrantNotFound.selector);
        sac.revokeGrant(eng, 0);
    }

    function test_RevertWhen_RevokeWithoutGranterRole() public {
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
        vm.prank(outsider);
        vm.expectRevert(abi.encodeWithSelector(
            IAccessControl.AccessControlUnauthorizedAccount.selector, outsider, GRANTER));
        sac.revokeGrant(eng, 0);
    }

    function test_GrantorRevokesOwnGrant() public {
        vm.startPrank(pm);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
        sac.revokeGrant(eng, 0);
        vm.stopPrank();
        assertFalse(sac.hasRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT));
    }

    function test_SbuAdminRevokesGrantInsideOwnScope() public {
        vm.prank(pm);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
        vm.prank(sbuAdmin);
        sac.revokeGrant(eng, 0);
        assertFalse(sac.hasRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT));
    }

    function test_RevertWhen_ScopedGrantorRevokesOutsideScope() public {
        // a project manager cannot revoke the SBU admin above it ...
        vm.prank(pm);
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.revokeGrant(sbuAdmin, 0);
        // ... nor a grant in another SBU
        sac.grantRoleScoped(eng, SAC.Role.Engineer, OTHER_SBU, PROJECT, 0);
        vm.prank(sbuAdmin);
        vm.expectRevert(SAC.ExceededGrantorScope.selector);
        sac.revokeGrant(eng, 0);
        assertTrue(sac.hasRoleScoped(eng, SAC.Role.Engineer, OTHER_SBU, PROJECT));
    }

    // ── bounds and pause ─────────────────────────────────────
    function test_RevertWhen_GrantCapExceeded() public {
        for (uint128 i = 1; i <= 16; ++i) sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, i, 0);
        vm.expectRevert(SAC.TooManyGrants.selector);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, 99, 0);
    }

    function test_PauseBlocksGrantsAndOnlyAdminCanPause() public {
        vm.prank(sbuAdmin);
        vm.expectRevert(abi.encodeWithSelector(
            IAccessControl.AccessControlUnauthorizedAccount.selector, sbuAdmin, ADMIN));
        sac.pause();

        sac.pause();
        vm.expectRevert(Pausable.EnforcedPause.selector);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
        sac.unpause();
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
    }

    // ── documented limits of the current contract ────────────
    /// The cap counts grants ever issued: revocation does not free a slot.
    function test_Documented_RevocationDoesNotFreeGrantSlot() public {
        for (uint128 i = 1; i <= 16; ++i) sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, i, 0);
        sac.revokeGrant(eng, 0);
        vm.expectRevert(SAC.TooManyGrants.selector);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, 99, 0);
    }

    /// Scope is contained in SBU, project and role; lifetime is not. A grantor whose own
    /// grant expires can issue a grant that outlives it.
    function test_Documented_GranteeExpiryNotBoundedByGrantorExpiry() public {
        address tempAdmin = makeAddr("tempAdmin");
        sac.grantRole(sac.GRANTER_ROLE(), tempAdmin);
        uint64 exp = uint64(block.timestamp + 1 hours);
        sac.grantRoleScoped(tempAdmin, SAC.Role.SbuAdmin, SBU, 0, exp);
        vm.prank(tempAdmin);
        sac.grantRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT, 0);
        vm.warp(exp + 1);
        assertTrue(sac.hasRoleScoped(eng, SAC.Role.Engineer, SBU, PROJECT));
    }

    // ── fuzzed containment property ──────────────────────────
    /// Whatever a scoped grantor asks for, a grant that succeeds lies inside its own SBU,
    /// obeys the role lattice, and (for a project manager) stays inside its project.
    function testFuzz_ScopedGrantorNeverExceedsOwnScope(
        bool usePm, uint8 roleRaw, uint128 sbu, uint128 project, uint64 expiry
    ) public {
        SAC.Role role = SAC.Role(bound(roleRaw, 0, 7));
        sbu = uint128(bound(sbu, 0, 3));
        project = uint128(bound(project, 0, 9));
        address grantor = usePm ? pm : sbuAdmin;

        vm.prank(grantor);
        try sac.grantRoleScoped(eng, role, sbu, project, expiry) {
            assertEq(sbu, SBU, "granted outside own SBU");
            if (usePm) {
                assertEq(uint8(role), uint8(SAC.Role.Engineer), "PM granted a non-Engineer role");
                assertEq(project, PROJECT, "PM granted outside own project");
            } else {
                assertTrue(
                    role == SAC.Role.Engineer || role == SAC.Role.QA || role == SAC.Role.Auditor
                        || (role == SAC.Role.ProjectManager && project != 0),
                    "SBU admin granted outside its lattice");
            }
        } catch {
            assertEq(sac.grantCount(eng), 0);
        }
    }
}
