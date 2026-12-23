// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Limits as VoteLimits} from "../p85/quality/Limits.sol";

// Loops are bounded by the immutable V/L/R/batch ceilings validated by custody at genesis.
// Fixed deployment modules are trusted; guard failures must revert the entire bounded operation.
// forge-lint: disable-start(require-revert-in-loop, calls-loop, reentrancy-no-eth)

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {
    Policy,
    Limits,
    CustodyConfig,
    ReserveInput,
    ReserveMember,
    RootRecord,
    RecordKind,
    SessionClosedData,
    AckData,
    RecoveryAckData,
    ClosureData,
    RetirementData,
    Position,
    Exposure,
    Assignment,
    SeatBinding,
    AssignmentSeat
} from "./P85Types.sol";
import {
    IRootRecords,
    ISealHistory,
    IPolicySource,
    IEvidence,
    IElectionPolicy,
    CaseView
} from "./IP85.sol";
import {KeyLib} from "./KeyLib.sol";
import {Quantize} from "./Quantize.sol";
import {VRC} from "../vr/VRConstants.sol";
import {IVRStanding, VRStandingView} from "../vr/VRStandingView.sol";
import {VRNativeCustody} from "../vr/VRNativeCustody.sol";
import {VRCodec} from "../vr/VRCodec.sol";
import {Member} from "../vr/VRTypes.sol";

import {CustodyStorage} from "./CustodyStorage.sol";

/// @title CustodyGenesis
/// @notice Fixed implementation for custody genesis, binding interning and election reservations.
/// StakeCustody authenticates this runtime before delegating the call in its own storage.
// forge-lint: disable-next-line(locked-ether)
contract CustodyGenesis is CustodyStorage {
    constructor(address factory_) CustodyStorage(factory_) {}

    /// @notice Factory-only genesis step 1: wire the fixed modules and parameters. The factory then
    /// calls `seedGenesis` once per manifest identity and `sealGenesis`, all in its constructor.
    function initialize(bytes32 manifestHash_, CustodyConfig calldata c) external {
        if (msg.sender != FACTORY) revert NotFactory();
        if (genesisStarted) revert AlreadyInitialized();
        if (
            c.treasury == address(0) || c.bondUnit == 0 || c.limits.vMax == 0 || c.limits.lMax == 0
                || c.limits.rMax < 3 || c.limits.maxBatch == 0
                || c.genesis.assignmentID == bytes32(0)
        ) revert InvalidGenesis();
        // Immutable development resource ceilings; alternative test genesis remains bounded.
        if (c.limits.vMax > 128) revert InvalidGenesis();
        if (c.limits.lMax > 8) revert InvalidGenesis();
        if (c.limits.rMax > 4) revert InvalidGenesis();
        if (c.limits.maxBatch > 32) revert InvalidGenesis();
        genesisStarted = true;
        manifestHash = manifestHash_;
        network = c.network;
        // forge-lint: disable-start(missing-events-access-control)
        election = c.election;
        evidence = c.evidence;
        policySource = c.policySource;
        roots = c.roots;
        treasury = c.treasury;
        bondUnit = c.bondUnit;
        minBond = c.minBond;
        limits = c.limits;
        deploymentDomain = c.deployment == address(0) ? address(this) : c.deployment;
        // forge-lint: disable-end(missing-events-access-control)
        genesisAssignmentID = c.genesis.assignmentID;
        Assignment storage a = assignments[c.genesis.assignmentID];
        a.state = ASSIGN_ACTIVE;
        a.lineage = c.genesis.lineage;
        a.rootEpoch = c.genesis.rootEpoch;
        a.evmEpoch = c.genesis.evmEpoch;
        a.firstRound = c.genesis.firstRound;
        a.offsetSet = true;
        a.policyID = IPolicySource(policySource).currentPolicyID();
    }

    /// @notice Factory-only genesis step 2: one manifest identity with its bond (msg.value) and an
    /// Active exposure in the genesis assignment. Manifest authentication replaces fresh possession.
    function seedGenesis(
        address owner,
        address withdrawal,
        bytes calldata rootKey,
        bytes calldata evmKey,
        address operatorPayee,
        bytes32 rootNode,
        bytes32 evmNode
    ) external payable {
        if (msg.sender != FACTORY) revert NotFactory();
        if (!genesisStarted || initialized) revert NotInitialized();
        // Only voting units are capped. Preserve the full funded lot.
        uint256 weight = msg.value / bondUnit;
        if (_compact() && weight > VoteLimits.MAX_VOTING_STAKE / bondUnit) {
            weight = VoteLimits.MAX_VOTING_STAKE / bondUnit;
        }
        if (
            owner == address(0) || withdrawal == address(0) || operatorPayee == address(0)
                || weight == 0 || weight > (_compact() ? type(uint64).max : WEIGHT_CAP_B)
                || nextStakingID >= limits.vMax
        ) revert InvalidGenesis();
        uint64 id = ++nextStakingID;
        bytes32 rootHash = _claimKey(rootKey, id, ROLE_ROOT);
        bytes32 evmHash = _claimKey(evmKey, id, ROLE_EVM);
        positions[id] = Position(owner, withdrawal, rootHash, bytes32(0), 1, 0, 0, 0, false);
        uint256 lotID = _newLot(id, msg.value);
        _principal[genesisAssignmentID][id] = msg.value;
        if (_compact()) {
            uint64 handle = _recordBinding(
                SeatBinding(id, 1, rootNode, rootHash, evmNode, evmHash, operatorPayee)
            );
            // forge-lint: disable-next-line(unsafe-typecast)
            _seats[genesisAssignmentID].push(_packSeat(id, handle, uint64(weight), uint64(weight)));
            _referenceSeat(id, 1, lotID, _exposureID(genesisAssignmentID, id));
        } else {
            uint256[] memory seeded = new uint256[](1);
            seeded[0] = lotID;
            bytes32 eid = _createExposure(
                genesisAssignmentID,
                id,
                1,
                // weight <= B is checked in seedGenesis, and the factory caps their total at B
                // forge-lint: disable-next-line(unsafe-typecast)
                uint64(weight),
                // forge-lint: disable-next-line(unsafe-typecast)
                uint64(weight), // at genesis q = x
                rootHash,
                evmHash,
                operatorPayee,
                seeded
            );
            assignments[genesisAssignmentID].exposureIDs.push(eid);
            // a VR generation: the genesis seat's member digest is VR's (the VR-domain exposure formula over GENESIS_RESULT)
            if (deploymentDomain != address(this)) {
                exposureMemberDigest[eid] = keccak256(
                    abi.encode(
                        EXPOSURE_DOMAIN,
                        network,
                        block.chainid,
                        deploymentDomain,
                        VRC.GENESIS_RESULT,
                        id
                    )
                );
            }
        }
    }

    /// @notice Factory-only genesis step 3: commit the exposure digests and seal initialization.
    function sealGenesis() external {
        if (msg.sender != FACTORY) revert NotFactory();
        if (!genesisStarted || initialized || nextStakingID == 0) revert NotInitialized();
        Assignment storage a = assignments[genesisAssignmentID];
        if (_compact()) {
            // The one-lot principals are the input. Store both projections before
            // folding the genesis commitments, keeping every funded lot intact.
            uint256[] storage seats = _seats[genesisAssignmentID];
            VoteLimits.Trial memory t;
            t.n = seats.length;
            if (t.n > 16) revert InvalidGenesis();
            for (uint256 i = 0; i < t.n; ++i) {
                t.units[i] = seats[i] >> 192;
            }
            if (VoteLimits.convert(t) == 0) revert InvalidGenesis();
            for (uint256 i = 0; i < t.n; ++i) {
                seats[i] = (seats[i] & type(uint128).max) | (t.votes[i] << 128) | (t.raw[i] << 192);
            }
            _foldCompact(genesisAssignmentID, false);
        } else {
            a.exposureDigest = _digestExposures(a.exposureIDs);
            a.keyDigest = _digestKeys(a.exposureIDs);
        }
        lastAckedAssignment = genesisAssignmentID;
        initialized = true;
        emit Initialized(manifestHash);
    }

    /// @notice Save the exact delegation version for subsequent reservations and evidence.
    function internSeatBinding(SeatBinding calldata binding) external {
        if (!initialized) revert NotInitialized();
        if (msg.sender != election) revert NotElection();
        if (_compact()) _recordBinding(binding);
    }

    /// @notice Reserve a primary candidate's exact lots and lock the incumbent exposures (the
    /// recovery slate K) for the session. Primary coverage and eligibility only; K is never
    /// filtered, never re-collateralized and never recreated.
    function reserveCandidate(ReserveInput calldata in_) external returns (bytes32 exposureDigest) {
        if (!initialized) revert NotInitialized();
        if (msg.sender != election) revert NotElection();
        if (_sessions[in_.resultID].state != 0) revert SessionExists();
        if (in_.assignmentID == bytes32(0) || assignments[in_.assignmentID].state != 0) {
            revert AssignmentExists();
        }
        if (in_.incumbentAssignmentID != lastAckedAssignment) revert IncumbentMismatch();
        Assignment storage incumbent = assignments[in_.incumbentAssignmentID];
        if (incumbent.lineage != in_.lineage) revert LineageMismatch();
        if (in_.members.length == 0 || in_.members.length > limits.vMax) {
            revert InvalidMemberCount();
        }

        Assignment storage a = assignments[in_.assignmentID];
        a.state = ASSIGN_RESERVED;
        a.lineage = in_.lineage;
        a.rootEpoch = in_.rootEpoch;
        a.evmEpoch = in_.evmEpoch;
        a.policyID = IPolicySource(policySource).currentPolicyID();

        if (_compact()) {
            if (in_.members.length > 16) revert InvalidMemberCount();
            _reserveCompact(in_);
        } else {
            uint64 previous = 0;
            for (uint256 i = 0; i < in_.members.length; ++i) {
                ReserveMember calldata m = in_.members[i];
                if (m.id <= previous) revert MembersUnsorted();
                previous = m.id;
                _principal[in_.assignmentID][m.id] = _checkPrimaryMember(in_.assignmentID, m);
                a.exposureIDs
                    .push(
                        _createExposure(
                            in_.assignmentID,
                            m.id,
                            positions[m.id].generation,
                            m.weight,
                            m.rawWeight,
                            m.rootKeyHash,
                            m.evmKeyHash,
                            m.operatorPayee,
                            m.lotIDs
                        )
                    );
            }
            a.exposureDigest = _digestExposures(a.exposureIDs);
            a.keyDigest = _digestKeys(a.exposureIDs);
        }
        exposureDigest = a.exposureDigest;

        _lockSession(in_.resultID, in_.assignmentID, in_.incumbentAssignmentID, in_.attempt);
        emit CandidateReserved(in_.resultID, in_.resultID, exposureDigest);
    }

    function _lockSession(bytes32 result, bytes32 assignmentID, bytes32 incumbentID, uint64 attempt)
        private
    {
        Assignment storage incumbent = assignments[incumbentID];
        if (deploymentDomain != address(this)) pendingPrimary = assignmentID;
        _sessions[result] = Session({
            state: SESSION_OPEN,
            assignmentID: assignmentID,
            lineage: incumbent.lineage,
            attempt: attempt,
            incumbentAssignmentID: incumbentID
        });
        // Lock the incumbent slate (K) for the session and keep one reference slot per incumbent lot
        // free for deriving K at recovery, so recovery can never be blocked by reference capacity.
        if (_compact()) {
            bytes32 source = _source(incumbentID);
            uint256[] storage seats = _seats[source];
            _slateState[incumbentID].locks++;
            for (uint256 i = 0; i < seats.length; ++i) {
                (,, uint256 lotID) = _seatLot(seats[i]);
                if (_lots[lotID].refCount >= limits.rMax) revert ReferenceCapacity();
            }
        } else {
            bytes32[] storage ids = incumbent.exposureIDs;
            for (uint256 i = 0; i < ids.length; ++i) {
                Exposure storage inc = exposures[ids[i]];
                inc.sessionLocks++;
                for (uint256 j = 0; j < inc.lotIDs.length; ++j) {
                    if (_lots[inc.lotIDs[j]].refCount >= limits.rMax) revert ReferenceCapacity();
                }
            }
        }
    }

    /// Carries the installed seats and their historical lots, even after a retirement request.
    function reserveNative(bytes32 result, uint64 attempt, Member[] memory members)
        external
        returns (bytes32[] memory lotDigests)
    {
        if (!initialized) revert NotInitialized();
        if (msg.sender != deploymentDomain || deploymentDomain == address(this)) {
            revert NotRegistry();
        }
        if (recordCursor != IRootRecords(roots).recordCount()) revert RecordOutOfOrder();
        bytes32 incumbentID = lastAckedAssignment;
        Assignment storage incumbent = assignments[incumbentID];
        if (incumbent.state != ASSIGN_ACTIVE || incumbent.closed) revert IncumbentMismatch();
        bytes32 assignmentID = keccak256(abi.encode(VRNativeCustody.ASSIGNMENT_DOMAIN, result));
        if (_sessions[result].state != 0) revert SessionExists();
        Assignment storage a = assignments[assignmentID];
        if (a.state != 0) revert AssignmentExists();
        if (members.length == 0 || members.length > VRC.MAX_COMMITTEE) revert InvalidMemberCount();
        a.state = ASSIGN_RESERVED;
        a.lineage = incumbent.lineage;
        a.rootEpoch = incumbent.rootEpoch + 1;
        a.evmEpoch = incumbent.evmEpoch + 1;
        a.policyID = incumbent.policyID;
        if (_compact()) {
            _reserveNativeCompact(assignmentID, incumbentID, members);
        } else {
            _reserveNativeExposures(assignmentID, incumbent, members);
        }
        _lockSession(result, assignmentID, incumbentID, attempt);
        lotDigests = new bytes32[](members.length);
        for (uint256 i = 0; i < members.length; ++i) {
            lotDigests[i] = members[i].exposureDigest;
        }
        bytes32 slot = VRNativeCustody.slot(result);
        bytes32 commitment = VRNativeCustody.commitment(
            result, assignmentID, incumbentID, VRCodec.membersDigest(members)
        );
        assembly ("memory-safe") {
            sstore(slot, commitment)
        }
        emit CandidateReserved(result, assignmentID, a.exposureDigest);
    }

    function _reserveNativeCompact(
        bytes32 assignmentID,
        bytes32 incumbentID,
        Member[] memory members
    ) private {
        bytes32 source = _source(incumbentID);
        uint256[] storage seats = _seats[source];
        uint256 j = 0;
        for (uint256 i = 0; i < members.length; ++i) {
            Member memory m = members[i];
            uint256 seat = 0;
            // Each packed seat has four independent uint64 fields.
            // forge-lint: disable-start(unsafe-typecast)
            while (j < seats.length) {
                seat = seats[j++];
                if (uint64(seat) >= m.id) break;
            }
            if (m.id == 0 || uint64(seat) != m.id || m.weight == 0 || m.rawWeight == 0) {
                revert WrongKey();
            }
            uint64 handle = uint64(seat >> 64);
            // forge-lint: disable-end(unsafe-typecast)
            SeatBinding storage b = _bindings[handle];
            if (
                b.generation != m.generation || b.rootNode != m.rootNodeWord
                    || b.evmNode != m.evmNodeWord || b.rootKeyHash != m.rootKeyHash
                    || b.evmKeyHash != m.evmKeyHash || b.payee != m.payee
            ) revert WrongKey();
            uint256 lot = _generationLots[m.id][m.generation][0];
            uint256 backing = _lots[lot].remaining;
            if (backing < minBond || backing < uint256(m.rawWeight) * bondUnit) {
                revert InsufficientCoverage();
            }
            uint256 installed = assignmentPrincipal(lastAckedAssignment, m.id);
            _principal[assignmentID][m.id] = backing < installed ? backing : installed;
            members[i].exposureDigest = keccak256(abi.encode(uint256(32), uint256(1), lot));
            _seats[assignmentID].push(_packSeat(m.id, handle, m.weight, m.rawWeight));
        }
        _foldCompact(assignmentID, true);
    }

    function _reserveNativeExposures(
        bytes32 assignmentID,
        Assignment storage incumbent,
        Member[] memory members
    ) private {
        uint256 j = 0;
        Assignment storage a = assignments[assignmentID];
        for (uint256 i = 0; i < members.length; ++i) {
            Member memory m = members[i];
            bytes32 eid = bytes32(0);
            while (j < incumbent.exposureIDs.length) {
                eid = incumbent.exposureIDs[j++];
                if (exposures[eid].id >= m.id) break;
            }
            Exposure storage old = exposures[eid];
            if (
                m.id == 0 || old.id != m.id || old.generation != m.generation || m.rawWeight == 0
                    || old.rootKeyHash != m.rootKeyHash || old.evmKeyHash != m.evmKeyHash
                    || old.operatorPayee != m.payee || old.referencesReleased || m.weight == 0
            ) revert WrongKey();
            uint256[] memory lots = old.lotIDs;
            uint256 backing = 0;
            for (uint256 k = 0; k < lots.length; ++k) {
                backing += _lots[lots[k]].remaining;
            }
            if (backing < minBond || backing < uint256(m.rawWeight) * bondUnit) {
                revert InsufficientCoverage();
            }
            uint256 installed = assignmentPrincipal(lastAckedAssignment, m.id);
            _principal[assignmentID][m.id] = backing < installed ? backing : installed;
            members[i].exposureDigest = keccak256(abi.encode(lots));
            a.exposureIDs
                .push(
                    _createExposure(
                        assignmentID,
                        m.id,
                        m.generation,
                        m.weight,
                        m.rawWeight,
                        m.rootKeyHash,
                        m.evmKeyHash,
                        m.payee,
                        lots
                    )
                );
        }
        a.exposureDigest = _digestExposures(a.exposureIDs);
        a.keyDigest = _digestKeys(a.exposureIDs);
    }

    /// @notice Capture the report anchors of a closed term (#1297/#1298), in custody's storage. Permissionless and once per term: the
    /// term's Closure must be applied (the caller opens its closure key with the H RecordID and terminal root R_H, which are stored for
    /// post-term evidence) and its successor root epoch installed in the B1 history. The anchors p0 and t0 are the authenticated progress
    /// and UC time of this call, never earlier than the moment the Closure, its attribution and the successor became jointly usable; every
    /// lot of the term then raises its floors from them (holds and evidence windows from p0, the time floor from t0) and stops waiting.
    /// Until then the term's lots cannot mature and no post-term report against the term is admitted.
    function anchorTerm(bytes32 assignmentID, bytes32 hRecordID, bytes32 terminalRoot) external {
        if (!initialized) revert NotInitialized();
        Assignment storage a = assignments[assignmentID];
        TermAnchor storage term = termAnchors[assignmentID];
        if (!a.closed || term.anchored) revert TermNotPending();
        if (
            a.closureKey
                != keccak256(
                    abi.encode(CLOSURE_DOMAIN, a.rootEpoch, hRecordID, a.hRound, terminalRoot)
                )
        ) revert ClosureOpeningMismatch();
        if (!ISealHistory(roots).sealEpoch(a.rootEpoch + 1).present) {
            revert SuccessorNotInstalled();
        }
        uint64 p0 = IRootRecords(roots).progress();
        uint64 t0 = IRootRecords(roots).ucTime();
        term.terminalRoot = terminalRoot;
        term.hRecordID = hRecordID;
        term.p0 = p0;
        term.t0 = t0;
        term.anchored = true;
        Policy memory terms = IPolicySource(policySource).policyAt(a.policyID);
        uint64 hold = terms.holdNormal > terms.holdSuffix ? terms.holdNormal : terms.holdSuffix;
        uint64 window = terms.evidenceWindow > terms.suffixEvidenceWindow
            ? terms.evidenceWindow
            : terms.suffixEvidenceWindow;
        uint64 holdUntil = p0 + hold;
        uint64 evidenceUntil = p0 + window;
        uint64 timeUntil = t0 + terms.timeFloor;
        if (_compact()) {
            uint256[] storage seats = _seats[_source(assignmentID)];
            for (uint256 i = 0; i < seats.length; ++i) {
                (,, uint256 lotID) = _seatLot(seats[i]);
                _anchorLot(_lots[lotID], holdUntil, evidenceUntil, timeUntil);
            }
        } else {
            for (uint256 i = 0; i < a.exposureIDs.length; ++i) {
                uint256[] storage ids = exposures[a.exposureIDs[i]].lotIDs;
                for (uint256 j = 0; j < ids.length; ++j) {
                    _anchorLot(_lots[ids[j]], holdUntil, evidenceUntil, timeUntil);
                }
            }
        }
        emit TermAnchored(assignmentID, p0, t0);
    }

    function _anchorLot(Lot storage l, uint64 hold, uint64 window, uint64 time) private {
        if (hold > l.holdUntil) l.holdUntil = hold;
        if (window > l.evidenceUntil) l.evidenceUntil = window;
        if (time > l.timeUntil) l.timeUntil = time;
        l.unanchoredTerms--;
    }

    function _matches(uint64 handle, ReserveMember calldata m) private view returns (bool) {
        SeatBinding storage b = _bindings[handle];
        return handle != 0 && b.rootKeyHash == m.rootKeyHash && b.evmKeyHash == m.evmKeyHash
            && b.payee == m.operatorPayee;
    }

    function _incumbentHandle(ReserveMember calldata m) private view returns (uint64) {
        uint256[] storage seats = _seats[_source(lastAckedAssignment)];
        for (uint256 i = 0; i < seats.length; ++i) {
            uint256 word = seats[i];
            // forge-lint: disable-start(unsafe-typecast)
            if (uint64(word) == m.id && m.weight <= uint64(word >> 128)) return uint64(word >> 64);
            // forge-lint: disable-end(unsafe-typecast)
        }
        revert WrongKey();
    }

    function _reserveCompact(ReserveInput calldata in_) private {
        uint64 previous = 0;
        uint256[] storage seats = _seats[in_.assignmentID];
        for (uint256 i = 0; i < in_.members.length; ++i) {
            ReserveMember calldata m = in_.members[i];
            if (m.id <= previous) revert MembersUnsorted();
            previous = m.id;
            _principal[in_.assignmentID][m.id] = _checkPrimaryMember(in_.assignmentID, m);
            uint64 handle = _latestBinding[m.id][positions[m.id].generation];
            // A newer delegation must never replace a carried binding.
            if (!_matches(handle, m) || carriedExclusion[_exposureID(in_.assignmentID, m.id)]) {
                handle = _incumbentHandle(m);
            }
            SeatBinding storage b = _bindings[handle];
            if (
                handle == 0 || m.rootKeyHash != b.rootKeyHash || m.evmKeyHash != b.evmKeyHash
                    || m.operatorPayee != b.payee
            ) revert WrongKey();
            seats.push(_packSeat(m.id, handle, m.weight, m.rawWeight));
        }
        _foldCompact(in_.assignmentID, true);
    }

    function _checkPrimaryMember(bytes32 assignment, ReserveMember calldata m)
        private
        returns (uint256 backing)
    {
        Position storage p = positions[m.id];
        if (p.owner == address(0)) revert UnknownIdentity();
        if (
            p.retirementRequested
                && (deploymentDomain == address(this)
                    || assignmentPrincipal(lastAckedAssignment, m.id) == 0)
        ) revert PrimaryRetiring();
        if (IEvidence(evidence).excluded(m.id)) {
            if (
                deploymentDomain == address(this)
                    || assignmentPrincipal(lastAckedAssignment, m.id) == 0
            ) revert IdentityExcluded();
            carriedExclusion[_exposureID(assignment, m.id)] = true;
        }
        if (m.weight == 0) revert ZeroWeight();
        if (
            m.rootKeyHash != p.rootKeyHash
                && (p.stagedRootKeyHash == bytes32(0) || m.rootKeyHash != p.stagedRootKeyHash)
        ) revert WrongKey();
        KeyRecord storage ek = _keys[m.evmKeyHash];
        if (ek.id != m.id || ek.role != ROLE_EVM) revert WrongKey();
        if (m.operatorPayee == address(0)) revert ZeroAddress();
        if (m.lotIDs.length != p.openLots) revert LotSetMismatch();
        uint256 previousLot = 0;
        for (uint256 j = 0; j < m.lotIDs.length; ++j) {
            uint256 lotID = m.lotIDs[j];
            if (lotID <= previousLot) revert LotSetMismatch();
            previousLot = lotID;
            Lot storage l = _lots[lotID];
            if (l.id != m.id || l.generation != p.generation || l.category == CAT_RELEASED) {
                revert LotNotEligible();
            }
            if (l.refCount >= limits.rMax) revert ReferenceCapacity();
            backing += l.remaining;
        }
        // the lots must cover the RAW weight x the committed q was derived from (q <= x), not q itself
        if (backing < uint256(m.rawWeight) * bondUnit) revert InsufficientCoverage();
    }
}
