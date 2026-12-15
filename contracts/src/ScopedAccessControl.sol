// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/// @title ScopedAccessControl — KAVACH role grants bounded by SBU/project scope and expiry
/// @notice Core invariant: a grantor can never grant authority beyond their own scope.
contract ScopedAccessControl is AccessControl, Pausable {
    bytes32 public constant GRANTER_ROLE = keccak256("GRANTER_ROLE");

    enum Role {
        None, SuperAdmin, SbuAdmin, SecurityOfficer, ProjectManager, Engineer, QA, Auditor
    }

    struct Grant {
        Role    role;
        uint128 sbuId;
        uint128 projectId;     // 0 = SBU-wide
        uint64  expiresAt;     // 0 = no expiry
        address grantedBy;
        bool    active;
    }

    mapping(address => Grant[]) private _grants;
    mapping(address => uint256) public grantCount;              // bounded: max 16
    uint256 public constant MAX_GRANTS = 16;

    event RoleGranted(address indexed to, Role role, uint128 sbu, uint128 project, uint64 expiry, address indexed by);
    event RoleRevoked(address indexed to, Role role, address indexed by);

    error NotRegistered();
    error BadRole();
    error TooManyGrants();
    error GrantNotFound();
    error ExceededGrantorScope();
    error NotActiveGrant();

    constructor() {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(GRANTER_ROLE, msg.sender);
    }

    // ── grant ────────────────────────────────────────────────
    /// @notice SbuAdmin may grant Engineer/PM/QA/Auditor within own SBU only.
    ///         ProjectManager may grant Engineer within own project only.
    ///         SuperAdmin/SecurityOfficer grants are governance-only (not supported here).
    function grantRoleScoped(
        address to,
        Role role,
        uint128 sbu,
        uint128 project,
        uint64 expiry
    ) external onlyRole(GRANTER_ROLE) whenNotPaused {
        if (role == Role.None || role == Role.SuperAdmin || role == Role.SecurityOfficer)
            revert BadRole();
        if (grantCount[to] >= MAX_GRANTS) revert TooManyGrants();
        if (!_scopeAllows(msg.sender, role, sbu, project)) revert ExceededGrantorScope();

        _grants[to].push(Grant(role, sbu, project, expiry, msg.sender, true));
        grantCount[to] += 1;
        emit RoleGranted(to, role, sbu, project, expiry, msg.sender);
    }

    /// @notice A grant may be revoked by governance, by the account that issued it, or by
    ///         a grantor whose own current scope would allow issuing it.
    function revokeGrant(address who, uint256 index) external onlyRole(GRANTER_ROLE) {
        if (index >= _grants[who].length) revert GrantNotFound();
        Grant storage g = _grants[who][index];
        if (!g.active) revert GrantNotFound();
        if (g.grantedBy != msg.sender && !_scopeAllows(msg.sender, g.role, g.sbuId, g.projectId))
            revert ExceededGrantorScope();
        g.active = false;
        emit RoleRevoked(who, g.role, msg.sender);
    }

    // ── scope containment (the invariant engine) ─────────────
    function _scopeAllows(address grantor, Role roleToGrant, uint128 sbu, uint128 project)
        internal view returns (bool)
    {
        // Governance grantors (holders of GRANTER_ROLE via multisig path) may grant any
        // scoped role — governance is the only path to SecurityOfficer/SuperAdmin, which
        // this contract refuses entirely, so containment holds structurally.
        if (hasRole(GRANTER_ROLE, grantor) && hasRole(DEFAULT_ADMIN_ROLE, grantor)) {
            return true; // governance multisig address only
        }

        Grant[] storage gs = _grants[grantor];
        bool asSbuAdmin;
        bool asProjectManager;
        for (uint256 i; i < gs.length; ++i) {
            Grant storage g = gs[i];
            if (!g.active) continue;
            if (g.expiresAt != 0 && g.expiresAt < block.timestamp) continue;
            if (g.sbuId != sbu) continue;

            if (g.role == Role.SbuAdmin) {
                asSbuAdmin = true;
                break;
            }
            if (g.role == Role.ProjectManager && (g.projectId == 0 || g.projectId == project)) {
                asProjectManager = true;
            }
        }

        // Role lattice. An SBU admin may grant ProjectManager (for a named project),
        // Engineer, QA and Auditor inside the SBU. A project manager may grant Engineer
        // inside the project(s) it manages, and nothing else.
        if (asSbuAdmin) {
            if (roleToGrant == Role.ProjectManager) return project != 0;
            return roleToGrant == Role.Engineer || roleToGrant == Role.QA || roleToGrant == Role.Auditor;
        }
        if (asProjectManager) return roleToGrant == Role.Engineer;
        return false;
    }

    // ── query ────────────────────────────────────────────────
    function hasRoleScoped(address who, Role role, uint128 sbu, uint128 project)
        external view returns (bool)
    {
        Grant[] storage gs = _grants[who];
        for (uint256 i; i < gs.length; ++i) {
            Grant storage g = gs[i];
            if (!g.active || g.role != role) continue;
            if (g.expiresAt != 0 && g.expiresAt < block.timestamp) continue;
            if (g.sbuId != sbu) continue;
            if (g.projectId != 0 && g.projectId != project) continue;
            return true;
        }
        return false;
    }

    function grantsOf(address who) external view returns (Grant[] memory) {
        return _grants[who];
    }

    // ── pause ────────────────────────────────────────────────
    function pause() external onlyRole(DEFAULT_ADMIN_ROLE) { _pause(); }
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) { _unpause(); }
}
