// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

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
    HolderRetirementData,
    Position,
    Exposure,
    Assignment,
    SeatBinding,
    AssignmentSeat
} from "./P85Types.sol";
import {IRootRecords, IPolicySource, IEvidence, IElectionPolicy, CaseView} from "./IP85.sol";
import {Quantize} from "./Quantize.sol";
import {VRLiability} from "../vr/VRLiability.sol";
import {IVRStanding, VRStandingView} from "../vr/VRStandingView.sol";
import {VRNativeCustody} from "../vr/VRNativeCustody.sol";
import {Member} from "../vr/VRTypes.sol";

import {CustodyGenesis} from "./CustodyGenesis.sol";
import {CustodyStorage} from "./CustodyStorage.sol";

/// @title StakeCustody
/// @notice Immutable native-UCT self-bond custody for the P85 PoS profile (design v5 sections 2-4).
/// Clean-room implementation written from the design; see docs/p85/PROVENANCE.md.
///
/// Holds identities, roles, lots, key history, assignment exposures and their references, retirement
/// anchors, penalty debit guards, and principal/bounty/treasury credits. Only verified reservation,
/// lifecycle, penalty and maturity transitions change principal; only a credit owner can claim.
///
/// Conservation after every successful call (section 3):
///     balance = F + E + D + C + U,  F + E + D = sum(remaining),  C = sum(credits),  U >= 0.
/// The fixed implementation handles genesis, election reservations and identity updates in custody's storage.
/// Custody authenticates its runtime before every delegation.
contract StakeCustody is CustodyStorage {
    /// @notice This custody's liability-holder index in its validator-registry generation (design section 3.9.1: P85 custody is holder 0
    /// of the PoS-prototype generation). A HolderRetirement record of any other holder is a no-op here.
    uint8 public constant HOLDER_INDEX = 0;
    /// @notice The fixed implementation for genesis, election reservations and identity updates.
    address public immutable GENESIS_IMPL;
    bytes32 private immutable GENESIS_IMPL_CODE_HASH;

    // A policy failure in a standing deployment does not undo certified custody records.
    event ElectionResolutionFailed(bytes32 indexed resultID);

    // The identity entry points bubble these errors from KeyLib through the fixed implementation.
    error BadKeyLength();
    error BadKeyPrefix();
    error KeyNotOnCurve();

    /// @param factory_ the deployment factory that will initialize this module, fixed at construction. The module is deployed first so
    /// the factory's own creation code stays small; only that factory can initialize it, and it can do so once.
    // forge-lint: disable-next-line(missing-zero-check)
    constructor(address factory_, address genesisImpl_) CustodyStorage(factory_) {
        if (genesisImpl_.code.length == 0) revert InvalidGenesis();
        GENESIS_IMPL = genesisImpl_;
        GENESIS_IMPL_CODE_HASH = genesisImpl_.codehash;
    }

    // --- genesis (delegated) ------------------------------------------------------------------

    /// @notice Factory-only genesis steps 1-3 run in CustodyGenesis, by delegatecall: the code lives there so this runtime keeps the room.
    /// `initialize` wires the fixed modules and parameters, `seedGenesis` takes one manifest identity with its bond (msg.value) and an Active
    /// exposure in the genesis assignment, `sealGenesis` fixes the genesis digests. The factory calls all of them in its constructor.
    function initialize(bytes32, CustodyConfig calldata) external {
        _genesis();
    }

    function seedGenesis(
        address,
        address,
        bytes calldata,
        bytes calldata,
        address,
        bytes32,
        bytes32
    ) external payable {
        _genesis();
    }

    function sealGenesis() external {
        _genesis();
    }

    function _genesis() private {
        if (msg.sender != FACTORY) revert NotFactory();
        _delegate();
    }

    function _implementation() private view returns (address impl) {
        impl = GENESIS_IMPL;
        if (impl.codehash != GENESIS_IMPL_CODE_HASH) revert InvalidGenesis();
    }

    function _delegate() private {
        address impl = _implementation();
        // The fixed implementation validates each entry point's caller and state.
        // forge-lint: disable-next-line(controlled-delegatecall)
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, 0, calldatasize())
            let ok := delegatecall(gas(), impl, ptr, calldatasize(), 0, 0)
            returndatacopy(ptr, 0, returndatasize())
            if iszero(ok) { revert(ptr, returndatasize()) }
            return(ptr, returndatasize())
        }
    }

    modifier whenInitialized() {
        _requireInitialized();
        _;
    }

    function _requireInitialized() private view {
        if (!initialized) revert NotInitialized();
    }

    // --- registration, keys, roles ------------------------------------------------------------

    /// @notice Register a new identity with a root-key possession proof in the fixed implementation.
    function register(bytes calldata rootKey, bytes calldata pop, address withdrawal)
        external
        whenInitialized
        returns (uint64 id)
    {
        id = abi.decode(
            _callIdentity(abi.encodeCall(CustodyGenesis.register, (rootKey, pop, withdrawal))),
            (uint64)
        );
    }

    function registerStanding(uint64, bytes calldata, address) external {
        _delegate();
    }

    /// @notice Create a lot for the value actually received. A new generation opens only when
    /// every old lot, including zero-balance ones, has matured.
    function bond(uint64 id) external payable whenInitialized returns (uint256 lotID) {
        Position storage p = _owned(id);
        if (msg.value == 0) revert ZeroValue();
        if (p.retirementRequested) {
            if (p.openLots != 0) revert GenerationClosing();
            p.generation++;
            p.retirementRequested = false;
            p.lotCount = 0;
        }
        if (p.lotCount >= limits.lMax) revert LotCapacity();
        bool first = p.openLots == 0;
        lotID = _newLot(id, msg.value);
        if (first) IElectionPolicy(election).syncLiveIndex(id);
        emit Bonded(id, p.generation, lotID, msg.value);
    }

    /// @notice Stage a root key through the fixed implementation until committed membership activates it.
    function proposeRootKey(uint64 id, bytes calldata key, bytes calldata pop)
        external
        whenInitialized
    {
        _callIdentity(abi.encodeCall(CustodyGenesis.proposeRootKey, (id, key, pop)));
    }

    function _callIdentity(bytes memory data) private returns (bytes memory) {
        address impl = _implementation();
        // forge-lint: disable-next-line(controlled-delegatecall)
        (bool ok, bytes memory result) = impl.delegatecall(data);
        if (!ok) {
            assembly ("memory-safe") { revert(add(result, 32), mload(result)) }
        }
        return result;
    }

    /// @notice Role changes (CustodyGenesis.proposeRoles / acceptRoles, run in this storage): the owner proposes a role tuple at the
    /// exact current role nonce; every nominated holder and, for a withdrawal change, the current withdrawal authority accept it.
    function proposeRoles(uint64, address, address, uint64) external {
        _delegate();
    }

    function acceptRoles(uint64, uint64, address, address) external {
        _delegate();
    }

    /// @notice Request full-generation retirement. It stops new lots and future primary
    /// eligibility; it releases nothing.
    function requestRetirement(uint64 id) external whenInitialized {
        Position storage p = _owned(id);
        if (p.retirementRequested) revert RetirementAlreadyRequested();
        if (p.openLots == 0) revert NoOpenLots();
        p.retirementRequested = true;
        if (deploymentDomain != address(this) && VRStandingView.enabled(deploymentDomain)) {
            IVRStanding(deploymentDomain).cancelStandingLifetime(id);
        }
        VRLiability.load().facts[id][p.generation].requested = true; // sticky (design 3.9.2)
        uint256[] storage ids = _generationLots[id][p.generation];
        for (uint256 i = 0; i < ids.length; ++i) {
            Lot storage l = _lots[ids[i]];
            if (l.category == CAT_FREE) _move(l, CAT_DRAINING);
        }
        emit RetirementRequested(id, p.generation);
    }

    /// @notice Cross-role key uniqueness for the EVM key bound through admitDelegation.
    function registerEvmKey(uint64 id, bytes32 evmKeyHash) external whenInitialized {
        if (msg.sender != election) revert NotElection();
        KeyRecord storage k = _keys[evmKeyHash];
        if (k.id != 0) {
            if (k.id == id && k.role == ROLE_EVM) return;
            revert KeyAlreadyUsed();
        }
        k.id = id;
        k.role = ROLE_EVM;
    }

    function internSeatBinding(SeatBinding calldata) external {
        _delegate();
    }

    function reserveCandidate(ReserveInput calldata) external returns (bytes32) {
        _delegate();
    }

    function reserveNative(bytes32, uint64, Member[] calldata) external returns (bytes32[] memory) {
        _delegate();
    }

    /// @notice Capture a closed term's report anchors (#1297/#1298; CustodyGenesis.anchorTerm): permissionless, once the term's
    /// successor root epoch is installed; the caller opens the applied Closure's key with its H RecordID and terminal root.
    function anchorTerm(bytes32, bytes32, bytes32) external {
        _delegate();
    }

    // --- root records -------------------------------------------------------------------------

    /// @notice Apply the next bounded prefix of authenticated root records, in order. Derived
    /// exposures are instantiated before the references they replace are closed.
    function applyRootRecords(uint32 maxRecords) external whenInitialized {
        // maxRecords == 0 yields an empty prefix and reverts below with EmptyBatch.
        if (maxRecords > limits.maxBatch) revert BatchTooLarge();
        IRootRecords source = IRootRecords(roots);
        uint64 available = source.recordCount();
        uint64 first = recordCursor;
        uint64 end = available;
        if (end - first > maxRecords) end = first + maxRecords;
        if (end == first) revert EmptyBatch();
        for (uint64 i = first; i < end; ++i) {
            RootRecord memory r = source.recordAt(i);
            if (r.index != i || r.predecessor != lastRecordID) revert RecordOutOfOrder();
            _applyRecord(r);
            lastRecordID = r.recordID;
        }
        recordCursor = end;
        VRLiability.load().cursor = end;
        emit RootRecordsApplied(first, end - 1, lastRecordID);
    }

    /// @dev Records custody does not own advance the cursor and change nothing (design section 4.2), so the hash chain stays whole and a
    /// detached holder can always catch up: kinds 6 and 7, a HolderRetirement of another holder, an Ack, SessionClosed or RecoveryAck of a
    /// result with no custody session, and a Closure of an assignment custody never reserved. A record of a known session or assignment
    /// still applies, or reverts, as before.
    function _applyRecord(RootRecord memory r) private {
        // Session records name their result in the first word; election learns how it ended, at the record's own anchors.
        uint8 outcome = SESSION_CLOSED;
        if (r.kind == RecordKind.None) revert UnknownRecordKind();
        if (r.kind <= RecordKind.RecoveryAck && _sessions[abi.decode(r.data, (bytes32))].state == 0)
        {
            return; // a foreign result
        }
        if (r.kind == RecordKind.SessionClosed) {
            _closeSession(abi.decode(r.data, (SessionClosedData)));
        } else if (r.kind == RecordKind.Ack) {
            _acknowledge(abi.decode(r.data, (AckData)));
            outcome = SESSION_ACKED;
        } else if (r.kind == RecordKind.RecoveryAck) {
            _recover(abi.decode(r.data, (RecoveryAckData)));
            outcome = SESSION_RECOVERED;
        } else if (r.kind == RecordKind.Closure) {
            ClosureData memory c = abi.decode(r.data, (ClosureData));
            if (assignments[c.assignmentID].state != 0) _closeLiability(c, r.progress, r.ucTime);
            return;
        } else if (r.kind == RecordKind.Retirement) {
            _importRetirement(abi.decode(r.data, (RetirementData)), r.progress, r.ucTime);
            return;
        } else if (r.kind == RecordKind.HolderRetirement) {
            HolderRetirementData memory h = abi.decode(r.data, (HolderRetirementData));
            if (h.holder == HOLDER_INDEX) {
                _importRetirement(
                    RetirementData(h.id, h.generation, h.refDigest), r.progress, r.ucTime
                );
            }
            return;
        } else {
            return; // Boundary, OutputRejected
        }
        bytes32 result = abi.decode(r.data, (bytes32));
        bytes32 slot = VRNativeCustody.slot(result);
        bytes32 nativeCommitment;
        assembly ("memory-safe") {
            nativeCommitment := sload(slot)
        }
        if (nativeCommitment != bytes32(0)) return;
        IElectionPolicy policy = IElectionPolicy(election);
        if (!VRStandingView.enabled(deploymentDomain)) {
            policy.resultResolved(result, outcome, r.progress, r.ucTime);
            return;
        }
        try policy.resultResolved{gas: 100_000}(result, outcome, r.progress, r.ucTime) {}
        catch {
            emit ElectionResolutionFailed(result);
        }
    }

    /// @dev Exact pre-H abort or ordered rejection: closes only this attempt.
    /// @dev The open session of a result and its Reserved assignment: the resolving records' common precondition.
    function _openSession(bytes32 resultID, bool recovers)
        private
        view
        returns (Session storage s, Assignment storage j)
    {
        s = _sessions[resultID];
        if (s.state == 0) revert UnknownSession();
        if (s.state != SESSION_OPEN) revert SessionNotOpen();
        j = assignments[s.assignmentID];
        if (j.state != ASSIGN_RESERVED) revert AssignmentNotReserved();
        // A saved J closure is resolved only by the RecoveryAck of J's own session: an ordinary Ack or a SessionClosed of J is an impossible
        // root history, and a RecoveryAck of another session would leave the closure pending and derive a second K.
        if (pendingAssignment != bytes32(0) && (pendingAssignment == s.assignmentID) != recovers) {
            revert PendingClosureUnresolved();
        }
    }

    function _activate(Assignment storage j, uint64 offset, uint64 firstRound) private {
        j.state = ASSIGN_ACTIVE;
        j.offset = offset;
        j.firstRound = firstRound;
        j.offsetSet = true;
    }

    function _closeSession(SessionClosedData memory d) private {
        (Session storage s, Assignment storage j) = _openSession(d.resultID, false);
        j.state = ASSIGN_ABORTED;
        s.state = SESSION_CLOSED;
        if (_compact()) {
            _releaseSlate(s.assignmentID, true);
        } else {
            for (uint256 i = 0; i < j.exposureIDs.length; ++i) {
                _forceRelease(exposures[j.exposureIDs[i]]);
            }
        }
        _unlockIncumbent(s.incumbentAssignmentID);
    }

    function _acknowledge(AckData memory d) private {
        (Session storage s, Assignment storage j) = _openSession(d.resultID, false);
        if (s.incumbentAssignmentID != lastAckedAssignment) revert IncumbentMismatch();
        _activate(j, d.offset, d.firstRound);
        _setH(assignments[s.incumbentAssignmentID], d.replacedHRound);
        // Root-key rotation activates only with committed membership.
        if (_compact()) {
            uint256[] storage seats = _seats[s.assignmentID];
            for (uint256 i = 0; i < seats.length; ++i) {
                // forge-lint: disable-next-line(unsafe-typecast)
                SeatBinding storage binding = _bindings[uint64(seats[i] >> 64)];
                _activateKey(binding.id, binding.rootKeyHash);
            }
        } else {
            for (uint256 i = 0; i < j.exposureIDs.length; ++i) {
                Exposure storage e = exposures[j.exposureIDs[i]];
                _activateKey(e.id, e.rootKeyHash);
            }
        }
        lastAckedAssignment = s.assignmentID;
        s.state = SESSION_ACKED;
        _unlockIncumbent(s.incumbentAssignmentID);
    }

    function _activateKey(uint64 id, bytes32 rootKeyHash) private {
        Position storage p = positions[id];
        p.rootKeyHash = rootKeyHash;
        if (rootKeyHash == p.stagedRootKeyHash) p.stagedRootKeyHash = bytes32(0);
    }

    /// @dev J committed H and never acknowledged; the exact incumbent slate K was committed and
    /// acknowledged instead. Derive K's exposures from the incumbent's locked records first.
    function _recover(RecoveryAckData memory d) private {
        (Session storage s, Assignment storage j) = _openSession(d.resultID, true);
        if (s.incumbentAssignmentID != lastAckedAssignment) revert IncumbentMismatch();
        Assignment storage incumbent = assignments[s.incumbentAssignmentID];
        if (d.recoveryAssignmentID == bytes32(0) || assignments[d.recoveryAssignmentID].state != 0)
        {
            revert AssignmentExists();
        }
        if (pendingAssignment == s.assignmentID) {
            if (j.hRound != d.jHRound) revert HRoundMismatch();
        }
        _activate(j, d.jOffset, d.jFirstRound);
        _setH(j, d.jHRound);

        Assignment storage k = assignments[d.recoveryAssignmentID];
        k.state = ASSIGN_ACTIVE;
        k.lineage = s.lineage;
        k.rootEpoch = d.kRootEpoch;
        k.evmEpoch = d.kEvmEpoch;
        k.offset = d.kOffset;
        k.firstRound = d.kFirstRound;
        k.offsetSet = true;
        k.policyID = incumbent.policyID; // captured policies of the incumbent slate
        if (_compact()) {
            _slateState[d.recoveryAssignmentID].source = _source(s.incumbentAssignmentID);
            _foldCompact(d.recoveryAssignmentID, true);
        } else {
            bytes32[] storage ids = incumbent.exposureIDs;
            for (uint256 i = 0; i < ids.length; ++i) {
                Exposure storage old = exposures[ids[i]];
                uint256[] memory oldLots = old.lotIDs;
                bytes32 kid = _createExposure(
                    d.recoveryAssignmentID,
                    old.id,
                    old.generation,
                    old.weight,
                    old.rawWeight,
                    old.rootKeyHash,
                    old.evmKeyHash,
                    old.operatorPayee,
                    oldLots
                );
                k.exposureIDs.push(kid);
                // K is exactly the incumbent committee: its members keep their member digest (VT-04)
                if (exposureMemberDigest[ids[i]] != bytes32(0)) {
                    exposureMemberDigest[kid] = exposureMemberDigest[ids[i]];
                }
            }
            k.exposureDigest = _digestExposures(k.exposureIDs);
            k.keyDigest = _digestKeys(k.exposureIDs);
        }
        lastAckedAssignment = d.recoveryAssignmentID;
        s.state = SESSION_RECOVERED;
        if (pendingAssignment == s.assignmentID) {
            pendingAssignment = bytes32(0);
            // J's lots counted the closed term when its Closure was staged
            _closeActive(s.assignmentID, j.closureKey, j.hRound, j.pClose, j.tClose, j, false);
        }
        _unlockIncumbent(s.incumbentAssignmentID);
    }

    function _setH(Assignment storage a, uint64 hRound) private {
        if (a.hKnown) {
            if (a.hRound != hRound) revert HRoundMismatch();
            return;
        }
        if (a.offsetSet && hRound < a.firstRound) revert HRoundBeforeActivation();
        a.hKnown = true;
        a.hRound = hRound;
    }

    /// @dev CloseLiability: the first closure fixes p_close and its UC time; repeats are no-ops.
    function _closeLiability(ClosureData memory d, uint64 pClose, uint64 tClose) private {
        Assignment storage a = assignments[d.assignmentID];
        // The Reserved J of the open session can be closed by the root before custody learns how the session ends: the closure is saved with
        // its own anchors and applied by the RecoveryAck that materializes J. Unknown and aborted assignments stay rejected.
        if (a.state != ASSIGN_ACTIVE && a.state != ASSIGN_RESERVED) revert AssignmentNotActive();
        if (d.exposureDigest != a.exposureDigest || d.keyHistoryDigest != a.keyDigest) {
            revert ClosureDigestMismatch();
        }
        // The closure identity is (closed root epoch, H record, H round) with the terminal root as part of its immutable value:
        // an assignment closes once, so any other H record, H round or terminal root conflicts with the first closure.
        bytes32 key = keccak256(
            abi.encode(CLOSURE_DOMAIN, a.rootEpoch, d.hRecordID, d.hRound, d.terminalRoot)
        );
        if (a.state == ASSIGN_ACTIVE) {
            _closeActive(d.assignmentID, key, d.hRound, pClose, tClose, a, true);
        } else if (pendingAssignment == bytes32(0)) {
            pendingAssignment = d.assignmentID;
            _countUnanchored(d.assignmentID, a);
            a.closureKey = key;
            a.hRound = d.hRound;
            a.pClose = pClose;
            a.tClose = tClose;
        } else if (pendingAssignment != d.assignmentID || a.closureKey != key) {
            revert ConflictingClosure(); // an identical repeat keeps the first anchors; another assignment never shares the one slot
        }
    }

    function _closeActive(
        bytes32 assignmentID,
        bytes32 key,
        uint64 hRound,
        uint64 pClose,
        uint64 tClose,
        Assignment storage a,
        bool count
    ) private {
        if (a.closed) {
            if (a.closureKey != key) revert ConflictingClosure();
            return;
        }
        _setH(a, hRound);
        a.closed = true;
        a.closureKey = key;
        a.pClose = pClose;
        a.tClose = tClose;
        uint64 endProgress = a.offset + (a.hRound - a.firstRound);
        uint64 anchor = endProgress > pClose ? endProgress : pClose;
        Policy memory terms = policyTerms(assignmentID);
        uint64 hold = terms.holdNormal > terms.holdSuffix ? terms.holdNormal : terms.holdSuffix;
        uint64 window = terms.evidenceWindow > terms.suffixEvidenceWindow
            ? terms.evidenceWindow
            : terms.suffixEvidenceWindow;
        uint64 holdUntil = anchor + hold;
        uint64 evidenceUntil = anchor + window;
        uint64 timeUntil = tClose + terms.timeFloor;
        if (_compact()) {
            bytes32 source = _source(assignmentID);
            uint256[] storage seats = _seats[source];
            for (uint256 i = 0; i < seats.length; ++i) {
                (uint64 id, uint64 generation, uint256 lotID) = _seatLot(seats[i]);
                _raiseAnchor(id, generation, anchor);
                _raiseFloors(_lots[lotID], holdUntil, evidenceUntil, timeUntil, count);
            }
            _releaseSlate(assignmentID, false);
        } else {
            for (uint256 i = 0; i < a.exposureIDs.length; ++i) {
                Exposure storage e = exposures[a.exposureIDs[i]];
                _raiseAnchor(e.id, e.generation, anchor);
                for (uint256 j = 0; j < e.lotIDs.length; ++j) {
                    _raiseFloors(_lots[e.lotIDs[j]], holdUntil, evidenceUntil, timeUntil, count);
                }
                _releaseIfClear(e);
            }
        }
        emit LiabilityClosed(assignmentID, pClose, tClose, anchor);
    }

    function _raiseAnchor(uint64 id, uint64 generation, uint64 anchor) private {
        if (_compact()) {
            VRLiability.Facts storage f = VRLiability.load().facts[id][generation];
            if (anchor > f.maxLiabilityAnchor) f.maxLiabilityAnchor = anchor;
            return;
        }
        if (anchor > _legacyMaxLiabilityAnchor[id][generation]) {
            _legacyMaxLiabilityAnchor[id][generation] = anchor;
            _writeFacts(id, generation);
        }
    }

    /// @dev A closing term's floors from its record anchors; `count`: the term starts awaiting its report anchors here (`anchorTerm`,
    /// #1297/#1298).
    function _raiseFloors(Lot storage l, uint64 hold, uint64 window, uint64 time, bool count)
        private
    {
        if (hold > l.holdUntil) l.holdUntil = hold;
        if (window > l.evidenceUntil) l.evidenceUntil = window;
        if (time > l.timeUntil) l.timeUntil = time;
        if (count) l.unanchoredTerms++;
    }

    /// @dev A staged Closure of the Reserved J: its lots await the term's report anchors from now (the RecoveryAck that closes J adds
    /// no write per lot, inside the record callback's gas budget).
    function _countUnanchored(bytes32 assignmentID, Assignment storage a) private {
        if (_compact()) {
            uint256[] storage seats = _seats[_source(assignmentID)];
            for (uint256 i = 0; i < seats.length; ++i) {
                (,, uint256 lotID) = _seatLot(seats[i]);
                _lots[lotID].unanchoredTerms++;
            }
        } else {
            for (uint256 i = 0; i < a.exposureIDs.length; ++i) {
                uint256[] storage ids = exposures[a.exposureIDs[i]].lotIDs;
                for (uint256 j = 0; j < ids.length; ++j) {
                    _lots[ids[j]].unanchoredTerms++;
                }
            }
        }
    }

    function _importRetirement(RetirementData memory d, uint64 pRet, uint64 tRet) private {
        Position storage p = positions[d.id];
        if (p.owner == address(0)) revert UnknownIdentity();
        if (p.generation != d.generation) revert StaleGeneration();
        if (!p.retirementRequested) revert RetirementNotRequested();
        RetirementInfo storage info = retirements[d.id][d.generation];
        if (info.imported) revert RetirementAlreadyImported();
        if (liveExposures(d.id, d.generation) != 0) revert RefsStillLive();
        if (d.refDigest != exposureChain(d.id, d.generation)) revert RefDigestMismatch();
        if (pRet < maxLiabilityAnchor(d.id, d.generation)) revert RetirementBeforeLiability();
        info.imported = true;
        info.pRet = pRet;
        info.tRet = tRet;
        emit RetirementImported(d.id, d.generation, pRet, tRet);
    }

    // --- evidence penalty ---------------------------------------------------------------------

    /// @notice Apply the capped penalty of an accepted case to one attributable lot. The case,
    /// exposure, remaining budget, remaining lifetime cap and debit marker are all read here; the
    /// caller (the fixed Evidence module) only triggers the transition.
    function applyPenalty(bytes32 caseID, uint256 lotID)
        external
        whenInitialized
        returns (uint256 debit, uint256 bounty, uint256 treasuryCredit)
    {
        if (msg.sender != evidence) revert NotEvidence();
        if (penaltyApplied[caseID][lotID]) revert PenaltyAlreadyApplied();
        CaseView memory c = IEvidence(evidence).caseInfo(caseID);
        bytes32 exposureID = c.exposureID;
        bytes32 assignmentID;
        if (_compact()) {
            uint256 ordinal;
            (assignmentID, ordinal) = IEvidence(evidence).caseLocation(caseID);
            AssignmentSeat memory seat = assignmentSeat(assignmentID, ordinal);
            if (seat.exposureID != exposureID || seat.lotID != lotID) revert LotNotInExposure();
        } else {
            if (!_exposureHasLot[exposureID][lotID]) revert LotNotInExposure();
            assignmentID = exposures[exposureID].assignmentID;
        }
        penaltyApplied[caseID][lotID] = true;
        Lot storage l = _lots[lotID];
        Policy memory terms = policyTerms(assignmentID);
        uint256 budgetLeft = c.budget - caseDebited[caseID];
        uint256 capRoom = (uint256(l.initial) * l.capBps) / BPS - l.penalized;
        // capRoom <= remaining always holds (cap <= 100% of initial and remaining = initial - penalized
        // until maturity, which Evidence's windows precede), so the cap also bounds the principal.
        debit = budgetLeft < capRoom ? budgetLeft : capRoom;
        if (debit != 0) {
            uint256 before_ = _bountyFor(caseDebited[caseID], terms);
            caseDebited[caseID] += debit;
            bounty = _bountyFor(caseDebited[caseID], terms) - before_;
            treasuryCredit = debit - bounty;
            // debit <= l.remaining, a uint128
            // forge-lint: disable-next-line(unsafe-typecast)
            l.remaining -= uint128(debit);
            // debit <= l.remaining, a uint128
            // forge-lint: disable-next-line(unsafe-typecast)
            l.penalized += uint128(debit);
            _subCategory(l.category, debit);
            credit[c.reporter] += bounty;
            credit[treasury] += treasuryCredit;
            totalCredits += debit;
        }
        emit PenaltyApplied(caseID, lotID, debit, bounty, treasuryCredit);
    }

    function _bountyFor(uint256 cumulativeDebit, Policy memory terms)
        private
        pure
        returns (uint256 amount)
    {
        amount = (cumulativeDebit * terms.bountyBps) / BPS;
        if (amount > terms.bountyCap) amount = terms.bountyCap;
    }

    // --- maturity and claims ------------------------------------------------------------------

    /// @notice Convert matured lots' remaining principal into withdrawal credit. Requires the full
    /// root-record prefix, closed references, imported retirement, strict round gates, the UC-time
    /// gate and no unsettled accepted evidence.
    function mature(uint256[] calldata lotIDs) external nonReentrant whenInitialized {
        if (lotIDs.length == 0) revert EmptyBatch();
        if (lotIDs.length > limits.maxBatch) revert BatchTooLarge();
        if (recordCursor != IRootRecords(roots).recordCount() || pendingAssignment != bytes32(0)) {
            revert RecordsPending();
        }
        uint64 p = IRootRecords(roots).progress();
        uint64 t = IRootRecords(roots).ucTime();
        for (uint256 i = 0; i < lotIDs.length; ++i) {
            _matureLot(lotIDs[i], p, t);
        }
    }

    function _matureLot(uint256 lotID, uint64 p, uint64 t) private {
        Lot storage l = _lots[lotID];
        if (l.id == 0) revert LotUnknown();
        if (l.category == CAT_RELEASED) revert LotAlreadyReleased();
        if (l.refCount != 0) revert LotStillReferenced();
        if (l.unanchoredTerms != 0) revert TermAnchorPending();
        RetirementInfo storage info = retirements[l.id][l.generation];
        if (!info.imported) revert RetirementNotImported();
        if (IEvidence(evidence).pendingHolds(lotID) != 0) revert EvidenceHoldPending();
        uint64 roundUntil = info.pRet + l.holdRetirement;
        if (l.holdUntil > roundUntil) roundUntil = l.holdUntil;
        if (p <= roundUntil) revert RoundGateNotMet();
        if (p <= l.evidenceUntil) revert EvidenceGateNotMet();
        uint64 timeUntil = info.tRet + l.timeFloor;
        if (l.timeUntil > timeUntil) timeUntil = l.timeUntil;
        if (t < timeUntil) revert TimeGateNotMet();

        Position storage pos = positions[l.id];
        uint256 amount = l.remaining;
        _subCategory(l.category, amount);
        l.remaining = 0;
        l.category = CAT_RELEASED;
        credit[pos.withdrawal] += amount;
        totalCredits += amount;
        emit LotMatured(lotID, pos.withdrawal, amount);
        // forge-lint: disable-next-line(reentrancy-no-eth)
        if (--pos.openLots == 0) IElectionPolicy(election).syncLiveIndex(l.id); // guarded by nonReentrant; fixed module
    }

    /// @notice Pull a credit. Debits before the guarded transfer; a failing recipient only reverts
    /// its own claim.
    function claim(uint256 amount, address to) external nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroValue();
        if (credit[msg.sender] < amount) revert InsufficientCredit();
        credit[msg.sender] -= amount;
        totalCredits -= amount;
        // the recipient is chosen by the creditor spending its own credit; debit precedes the call
        // forge-lint: disable-next-line(arbitrary-send-eth)
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit CreditClaimed(msg.sender, to, amount);
    }

    // --- internals ----------------------------------------------------------------------------

    function _unlockIncumbent(bytes32 incumbentAssignmentID) private {
        if (_compact()) {
            _slateState[incumbentAssignmentID].locks--;
            _releaseSlate(incumbentAssignmentID, false);
            return;
        }
        bytes32[] storage ids = assignments[incumbentAssignmentID].exposureIDs;
        for (uint256 i = 0; i < ids.length; ++i) {
            Exposure storage e = exposures[ids[i]];
            e.sessionLocks--;
            _releaseIfClear(e);
        }
    }

    function _releaseSlate(bytes32 assignmentID, bool aborting) private {
        SlateState storage state = _slateState[assignmentID];
        if (
            state.released || (!aborting && (!assignments[assignmentID].closed || state.locks != 0))
        ) return;
        state.released = true;
        bytes32 source = _source(assignmentID);
        uint256[] storage seats = _seats[source];
        for (uint256 i = 0; i < seats.length; ++i) {
            (uint64 id, uint64 generation, uint256 lotID) = _seatLot(seats[i]);
            VRLiability.Facts storage f = VRLiability.load().facts[id][generation];
            f.liveExposures--;
            f.lotReferences--;
            _unreference(_lots[lotID], positions[id]);
        }
    }

    function _unreference(Lot storage lot, Position storage p) private {
        lot.refCount--;
        if (lot.refCount == 0 && lot.category == CAT_ENCUMBERED) {
            _move(
                lot,
                p.retirementRequested && p.generation == lot.generation ? CAT_DRAINING : CAT_FREE
            );
        }
    }

    /// @dev References are released only when the obligation is closed (or never committed) and no
    /// session lock remains.
    function _releaseIfClear(Exposure storage e) private {
        if (e.referencesReleased || e.sessionLocks != 0) return;
        if (!assignments[e.assignmentID].closed) return;
        _forceRelease(e);
    }

    function _forceRelease(Exposure storage e) private {
        if (e.referencesReleased) return;
        e.referencesReleased = true;
        _legacyLiveExposures[e.id][e.generation]--;
        Position storage p = positions[e.id];
        for (uint256 i = 0; i < e.lotIDs.length; ++i) {
            _unreference(_lots[e.lotIDs[i]], p);
        }
        _writeFacts(e.id, e.generation);
    }

    // --- getters ------------------------------------------------------------------------------

    function liveExposures(uint64 id, uint64 generation) public view returns (uint32) {
        return _compact()
            ? VRLiability.load().facts[id][generation].liveExposures
            : _legacyLiveExposures[id][generation];
    }

    function exposureChain(uint64 id, uint64 generation) public view returns (bytes32) {
        return _compact()
            ? VRLiability.load().facts[id][generation].refDigest
            : _legacyExposureChain[id][generation];
    }

    function maxLiabilityAnchor(uint64 id, uint64 generation) public view returns (uint64) {
        return _compact()
            ? VRLiability.load().facts[id][generation].maxLiabilityAnchor
            : _legacyMaxLiabilityAnchor[id][generation];
    }

    function assignmentSeatCount(bytes32 assignmentID) external view returns (uint256) {
        return _seats[_source(assignmentID)].length;
    }

    function assignmentSeat(bytes32 assignmentID, uint256 ordinal)
        public
        view
        returns (AssignmentSeat memory)
    {
        bytes32 source = _source(assignmentID);
        return _readSeat(assignmentID, source, _seats[source][ordinal]);
    }

    /// @notice A lot's fields (the unanchored-term count has its own getter, so this tuple is unchanged).
    function lots(uint256 lotID)
        external
        view
        returns (
            uint64 id,
            uint64 generation,
            uint128 initial,
            uint128 remaining,
            uint128 penalized,
            uint8 category,
            uint16 capBps,
            uint32 refCount,
            uint64 holdRetirement,
            uint64 timeFloor,
            uint64 holdUntil,
            uint64 evidenceUntil,
            uint64 timeUntil
        )
    {
        Lot storage l = _lots[lotID];
        return (
            l.id,
            l.generation,
            l.initial,
            l.remaining,
            l.penalized,
            l.category,
            l.capBps,
            l.refCount,
            l.holdRetirement,
            l.timeFloor,
            l.holdUntil,
            l.evidenceUntil,
            l.timeUntil
        );
    }

    /// @notice Closed terms of the lot still awaiting their report anchors; the lot cannot mature until zero.
    function lotUnanchoredTerms(uint256 lotID) external view returns (uint32) {
        return _lots[lotID].unanchoredTerms;
    }

    function generationLots(uint64 id, uint64 generation) external view returns (uint256[] memory) {
        return _generationLots[id][generation];
    }

    function keyOwner(bytes32 keyHash) external view returns (uint64 id, uint8 role) {
        KeyRecord storage k = _keys[keyHash];
        return (k.id, k.role);
    }

    function exposureLots(bytes32 exposureID) external view returns (uint256[] memory) {
        return exposures[exposureID].lotIDs;
    }

    function assignmentExposures(bytes32 assignmentID) external view returns (bytes32[] memory) {
        if (!_compact()) return assignments[assignmentID].exposureIDs;
        uint256[] storage seats = _seats[_source(assignmentID)];
        bytes32[] memory ids = new bytes32[](seats.length);
        for (uint256 i = 0; i < ids.length; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            ids[i] = _exposureID(assignmentID, uint64(seats[i]));
        }
        return ids;
    }

    function policyTerms(bytes32 assignmentID) public view returns (Policy memory) {
        return IPolicySource(policySource).policyAt(assignments[assignmentID].policyID);
    }

    function session(bytes32 resultID) external view returns (Session memory) {
        return _sessions[resultID];
    }
}

// forge-lint: disable-end(require-revert-in-loop, calls-loop, reentrancy-no-eth)
