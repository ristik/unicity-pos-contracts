// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Policy, Position} from "./P85Types.sol";
import {IEvidence, IPolicySource} from "./IP85.sol";
import {CustodyStorage} from "./CustodyStorage.sol";
import {KeyLib} from "./KeyLib.sol";
import {IQuality} from "../vr/Quality.sol";
import {VRLiability} from "../vr/VRLiability.sol";
import {IVRStanding, VRStandingView} from "../vr/VRStandingView.sol";

/// @notice Fixed implementation of custody identity, role and exit operations.
contract CustodyIdentity is CustodyStorage {
    constructor(address factory_) CustodyStorage(factory_) {}

    error StandingRegistrationRequired();

    /// @notice Register a new identity owned by the caller, proving possession of its root key.
    function register(bytes calldata rootKey, bytes calldata pop, address withdrawal)
        external
        returns (uint64 id)
    {
        if (!initialized) revert NotInitialized();
        if (withdrawal == address(0)) revert ZeroAddress();
        if (VRStandingView.enabled(
                deploymentDomain == address(this) ? address(0) : deploymentDomain
            )) {
            revert StandingRegistrationRequired();
        }
        bytes32 digest = keccak256(
            abi.encode(
                POP_REGISTER,
                network,
                block.chainid,
                address(this),
                msg.sender,
                withdrawal,
                keccak256(rootKey),
                registerNonce[msg.sender]
            )
        );
        _requireRootKeyProof(rootKey, digest, pop);
        registerNonce[msg.sender]++;
        id = ++nextStakingID;
        _registerIdentity(id, rootKey, withdrawal);
    }

    /// Opens custody against the ID already allocated and admitted by VR.
    function registerStanding(uint64 id, bytes calldata rootKey, address withdrawal) external {
        if (!initialized) revert NotInitialized();
        if (withdrawal == address(0)) revert ZeroAddress();
        if (id == 0 || positions[id].owner != address(0)) revert UnknownIdentity();
        if (
            deploymentDomain == address(this) || !VRStandingView.enabled(deploymentDomain)
                || !IVRStanding(deploymentDomain).admitsCustody(id, msg.sender, keccak256(rootKey))
        ) revert StandingRegistrationRequired();
        if (id > nextStakingID) nextStakingID = id;
        _registerIdentity(id, rootKey, withdrawal);
    }

    function _registerIdentity(uint64 id, bytes calldata rootKey, address withdrawal) private {
        bytes32 keyHash = _claimKey(rootKey, id, ROLE_ROOT);
        positions[id] = Position({
            owner: msg.sender,
            withdrawal: withdrawal,
            rootKeyHash: keyHash,
            stagedRootKeyHash: bytes32(0),
            generation: 1,
            roleNonce: 0,
            openLots: 0,
            lotCount: 0,
            retirementRequested: false
        });
        emit Registered(id, msg.sender, keyHash, withdrawal);
    }

    /// @notice Increase one bond without changing existing assignments or release gates.
    function topUp(uint64 id, uint64 generation, uint256 expectedRemainingPrincipal)
        external
        payable
    {
        if (!initialized) revert NotInitialized();
        Position storage p = _owned(id);
        if (generation != p.generation) revert StaleGeneration();
        if (p.retirementRequested) revert GenerationClosing();
        if (p.openLots == 0) revert NoOpenLots();
        if (p.lotCount != 1) revert LotCapacity();
        if (IEvidence(evidence).excluded(id)) revert IdentityExcluded();
        Lot storage l = _lots[_generationLots[id][generation][0]];
        if (l.remaining != expectedRemainingPrincipal) revert StalePrincipal();
        if (msg.value == 0) revert ZeroValue();
        Policy memory terms = IPolicySource(policySource).policy();
        if (msg.value < terms.minTopUp) revert TopUpTooSmall();
        if (msg.value > type(uint128).max - l.initial) revert AmountTooLarge();
        // forge-lint: disable-next-line(unsafe-typecast)
        uint128 amount = uint128(msg.value);
        l.initial += amount;
        l.remaining += amount;
        _addCategory(l.category, amount);
        if (terms.lifetimeCapBps > l.capBps) l.capBps = terms.lifetimeCapBps;
        if (terms.holdRetirement > l.holdRetirement) l.holdRetirement = terms.holdRetirement;
        if (terms.timeFloor > l.timeFloor) l.timeFloor = terms.timeFloor;

        if (deploymentDomain != address(this)) IQuality(deploymentDomain).refreshOffer(id);
        emit ToppedUp(id, generation, msg.sender, amount);
    }

    /// @notice Stage a future root key; it activates only with committed membership.
    function proposeRootKey(uint64 id, bytes calldata key, bytes calldata pop) external {
        if (!initialized) revert NotInitialized();
        Position storage p = _owned(id);
        bytes32 digest = keccak256(
            abi.encode(
                POP_ROOT_KEY,
                network,
                block.chainid,
                address(this),
                id,
                p.generation,
                keccak256(key),
                p.roleNonce
            )
        );
        _requireRootKeyProof(key, digest, pop);
        bytes32 keyHash = _claimKey(key, id, ROLE_ROOT);
        p.stagedRootKeyHash = keyHash;
        if (deploymentDomain != address(this)) IQuality(deploymentDomain).refreshOffer(id);
    }

    /// @notice The owner proposes a role tuple at the exact current role nonce. Every nominated
    /// holder must accept; replacing the withdrawal authority also needs the current withdrawal
    /// authority's consent, given by calling `acceptRoles` as that authority.
    function proposeRoles(uint64 id, address newOwner, address newWithdrawal, uint64 nonce)
        external
    {
        if (!initialized) revert NotInitialized();
        Position storage p = positions[id];
        if (p.owner == address(0)) revert UnknownIdentity();
        if (p.owner != msg.sender) revert NotOwner();
        if (nonce != p.roleNonce) revert RoleNonceMismatch();
        if (newOwner == address(0) || newWithdrawal == address(0)) revert ZeroAddress();
        uint8 required = 0;
        if (newOwner != p.owner) required |= ROLE_BIT_OWNER;
        if (newWithdrawal != p.withdrawal) required |= ROLE_BIT_WITHDRAWAL | ROLE_BIT_CONSENT;
        if (required == 0) revert NoRoleChange();
        _pendingRoles[id] = PendingRoles(newOwner, newWithdrawal, nonce, required, 0);
        emit RolesProposed(id, newOwner, newWithdrawal, nonce);
    }

    /// @notice A nominated holder accepts (or the current withdrawal authority consents); once
    /// every required acceptance is in, the tuple installs atomically. Calldata binds both nominated
    /// addresses, so replacing a pending proposal cannot redirect an already prepared acceptance.
    /// Existing credits keep their creditor.
    function acceptRoles(uint64 id, uint64 nonce, address newOwner, address newWithdrawal)
        external
    {
        if (!initialized) revert NotInitialized();
        Position storage p = positions[id];
        PendingRoles storage r = _pendingRoles[id];
        if (r.required == 0 || r.nonce != nonce) revert NoPendingRoles();
        if (nonce != p.roleNonce) revert RoleNonceMismatch();
        if (newOwner != r.newOwner || newWithdrawal != r.newWithdrawal) revert RoleTupleMismatch();
        uint8 bits = 0;
        if (msg.sender == r.newOwner) bits |= ROLE_BIT_OWNER;
        if (msg.sender == r.newWithdrawal) bits |= ROLE_BIT_WITHDRAWAL;
        if (msg.sender == p.withdrawal) bits |= ROLE_BIT_CONSENT;
        bits &= r.required;
        if (bits == 0) revert NotNominated();
        r.given |= bits;
        if (r.given != r.required) return;
        if (
            p.owner != r.newOwner && deploymentDomain != address(this)
                && VRStandingView.enabled(deploymentDomain)
        ) {
            // The fixed registry verifies the old owner before custody switches roles.
            // forge-lint: disable-next-line(reentrancy-no-eth)
            IVRStanding(deploymentDomain).transferStandingOwner(id, p.owner, r.newOwner);
        }
        p.owner = r.newOwner;
        p.withdrawal = r.newWithdrawal;
        p.roleNonce++;
        emit RolesAccepted(id, r.newOwner, r.newWithdrawal, nonce);
        delete _pendingRoles[id];
    }

    function _requireRootKeyProof(bytes memory key, bytes32 digest, bytes memory pop) private view {
        if (!KeyLib.verify(key, digest, pop)) revert BadPossessionProof();
    }

    /// @notice Request full-generation retirement. Seated requests remain eligible until an accepted departure.
    function requestRetirement(uint64 id) external {
        if (!initialized) revert NotInitialized();
        Position storage p = _owned(id);
        if (p.retirementRequested) revert RetirementAlreadyRequested();
        if (p.openLots == 0) revert NoOpenLots();
        p.retirementRequested = true;
        if (deploymentDomain != address(this)) IQuality(deploymentDomain).requestExit(id);
        VRLiability.load().facts[id][p.generation].requested = true; // sticky (design 3.9.2)
        uint256[] storage ids = _generationLots[id][p.generation];
        for (uint256 i = 0; i < ids.length; ++i) {
            Lot storage l = _lots[ids[i]];
            if (l.category == CAT_FREE) _move(l, CAT_DRAINING);
        }
        emit RetirementRequested(id, p.generation);
    }

    /// @notice Cross-role key uniqueness for the EVM key bound through admitDelegation.
    function registerEvmKey(uint64 id, bytes32 evmKeyHash) external {
        if (!initialized) revert NotInitialized();
        if (msg.sender != election) revert NotElection();
        KeyRecord storage k = _keys[evmKeyHash];
        if (k.id != 0) {
            if (k.id == id && k.role == ROLE_EVM) return;
            revert KeyAlreadyUsed();
        }
        k.id = id;
        k.role = ROLE_EVM;
    }
}
