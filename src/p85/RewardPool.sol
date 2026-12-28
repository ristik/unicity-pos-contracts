// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

// Loops are bounded: at most MAX_MEMBERS committee members, the policy snapshots since the last interval, and two records per call. The
// getters of custody return more fields than this module needs, so the unused ones are dropped on purpose.
// forge-lint: disable-start(calls-loop, unused-return, uninitialized-local)

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {IEvidence, IRootRecords, GovernanceSnapshot} from "./IP85.sol";
import {AssignmentSeat, RecordKind, RootRecord} from "./P85Types.sol";

interface IRewardCustody {
    function evidence() external view returns (address);
    function recordCursor() external view returns (uint64);
    function session(bytes32 resultID)
        external
        view
        returns (
            uint8 state,
            bytes32 assignmentID,
            bytes32 lineage,
            uint64 attempt,
            bytes32 incumbentAssignmentID
        );
    function assignmentSeatCount(bytes32 assignmentID) external view returns (uint256);
    function assignmentSeat(bytes32 assignmentID, uint256 ordinal)
        external
        view
        returns (AssignmentSeat memory);
    function assignmentExposures(bytes32 assignmentID) external view returns (bytes32[] memory);
    function exposures(bytes32 exposureID)
        external
        view
        returns (
            bytes32 assignmentID,
            uint64 id,
            uint64 generation,
            uint64 weight,
            uint64 rawWeight,
            bytes32 rootKeyHash,
            bytes32 evmKeyHash,
            address operatorPayee,
            bool referencesReleased,
            uint32 sessionLocks
        );
    function assignments(bytes32 assignmentID)
        external
        view
        returns (
            uint8 state,
            bytes32 lineage,
            uint64 rootEpoch,
            uint64 evmEpoch,
            uint64 offset,
            uint64 firstRound,
            bool offsetSet,
            bool hKnown,
            uint64 hRound,
            bool closed,
            uint64 pClose,
            uint64 tClose,
            bytes32 closureKey,
            bytes32 exposureDigest,
            bytes32 keyDigest,
            uint32 policyID
        );
}

/// @dev The registry's record source with the length of the source log as of its last import: above `recordCount` while records wait.
interface IRewardRecords is IRootRecords {
    function recordTargetCount() external view returns (uint64);
}

interface IRewardGovernance {
    function currentPolicyID() external view returns (uint32);
    function rewardRateAt(uint32 policyID) external view returns (uint128);
    function snapshotAt(uint32 policyID) external view returns (GovernanceSnapshot memory);
}

/// @title RewardPool
/// @notice Funded operator rewards (T8 #47 / P7 #54, briefs/t8-p7-design.md sections 4 and 5). Rewards are paid from an explicitly funded
/// pool, per authenticated assignment interval, to the operator payees frozen in that assignment's exposures, by pull claim. Nothing is
/// minted; custody, treasury credits, fees and bridge backing are never touched; `FeeCollector.rewardPot` is not counted (design section 6).
///
/// The timeline is certified time (UC time, whole seconds), derived from the authenticated root records alone (read from the pinned
/// registry, only once custody has applied them), never from caller-supplied finality, weights or current mutable payees:
///   - the genesis assignment owns [genesis UC time, ...);
///   - an Ack ends the incumbent at the record's own `ucTime` and starts the successor there;
///   - a RecoveryAck ends the incumbent at the record's `ucTime` and starts K there. J, which was never acknowledged, gets the empty
///     interval at that time: no record holds the time of its offsets;
///   - an Ack or RecoveryAck of a result custody has no session for (a foreign result: another module's or a native output) ends the
///     owned segment at its `ucTime` and opens a NONE segment that accrues nothing, until an owned Ack or RecoveryAck ends it (section
///     4.4 of the validator-registry design); `closeInterval` skips an ended NONE segment and is NothingToDo on an open NONE tail;
///   - SessionClosed, Closure, Retirement, Boundary, OutputRejected and HolderRetirement records move no boundary, so an aborted candidate
///     earns nothing.
/// Intervals are half-open [a, b). `b` is the earliest of: the owner's end, the next point of the fixed grid (the multiples of GRID seconds),
/// and the time a later policy snapshot (a new reward rate) took effect. A caller chooses no endpoint and no length. Every end is a
/// number the records hold, and an interval starts where the last one ended, so no second is paid twice or left out, also when several
/// rounds share a second. Seconds in which the chain stood still are paid like any other.
/// An interval is closed only up to the registry's current UC time (`b <= ucTime`), and the tail of the latest assignment only while this
/// pool and custody have read every record of the source log as of the registry's last import. A record ordered later cannot carry an
/// earlier time: it has the timestamp of its root block, block timestamps never decrease, and the registry's time is that of the root
/// block it last imported from. So the tail never settles past a transition that is still to come, also while a handover is pending.
///
/// For L = b - a seconds and the rate q in force at `a`: nominal = floor(q * L / 1000), budget = min(nominal, available). Each member of
/// the owning assignment, in the exposures' canonical order, is credited floor(budget * weight / totalWeight) (the committed, quantized
/// weight); the rounding dust returns to `available` in the same call, so no later budget depends on how work was split across calls. A
/// committee has at most MAX_MEMBERS members (the election's nMax), so one call closes one interval and settles all of it atomically.
/// A member with an accepted proof against it (`Evidence.excludedFrom`) earns nothing for an interval that ends after the UC time of the
/// acceptance. Its share is not split among the others: it returns to `available` like the dust. The rule compares the interval's own end
/// with the recorded time, so the result does not depend on when the interval is closed. Credits of earlier intervals stay claimable.
/// Zero funding or a zero rate gives a zero budget and still advances the cursor; later funding never reopens a closed interval.
/// A failure of any reward step reverts only that call: it never blocks an election, a recovery, a penalty or an exit.
///
/// Conservation, after every call: balance = available + operatorCredits + surplus, with surplus >= 0 (forced value is surplus).
// forge-lint: disable-next-line(locked-ether)
contract RewardPool is ReentrancyGuard {
    error ZeroAddress();
    error NothingToDo();
    error NotCaughtUp();
    error TimelineMismatch();
    error RecordOutOfOrder();
    error CommitteeTooLarge();
    error ZeroTotalWeight();
    error InsufficientCredit();
    error TransferFailed();
    error TooManyRecords();
    error NoDirectPayment();

    struct Segment {
        bytes32 assignmentID;
        uint64 start; // UC seconds
        uint64 end; // UC seconds, exclusive; meaningful when `ended`
        bool ended;
    }

    event Funded(address indexed from, uint256 amount);
    event TimelineExtended(uint64 indexed recordIndex, uint256 segments);
    event IntervalClosed(
        uint256 indexed segment,
        uint64 start,
        uint64 end,
        uint128 rate,
        uint256 budget,
        uint256 distributed
    );
    event Credited(address indexed payee, uint256 amount);
    event Claimed(address indexed payee, address indexed to, uint256 amount);

    /// @dev The fixed closing grid: the multiples of 1,000 certified seconds. It is not anchored at the genesis time, so the runtime code does
    /// not depend on it.
    uint64 public constant GRID = 1_000;
    uint256 public constant MAX_MEMBERS = 16;
    uint32 public constant MAX_RECORDS_PER_CALL = 2;
    uint256 internal constant RATE_UNITS = 1_000; // the rate is per 1,000 certified seconds

    IRewardRecords public immutable ROOTS;
    IRewardCustody public immutable CUSTODY;
    IRewardGovernance public immutable GOVERNANCE;
    IEvidence public immutable EVIDENCE;

    Segment[] private _segments;
    uint256 public segmentCursor; // the segment the next interval belongs to
    uint64 public nextStart; // the UC time at which the next interval begins
    uint32 public rateCursor; // the policy snapshot whose rate is in force at nextStart
    uint64 public recordCursor; // this pool's own cursor over the authenticated records
    bytes32 public lastRecordID;

    uint256 public available;
    uint256 public totalCredits;
    mapping(address => uint256) public credits;

    /// @param genesisAssignmentID the genesis assignment of the manifest; its rewards start at the genesis UC time, as the first election
    /// cadence does.
    constructor(address roots, address custody, address governance, bytes32 genesisAssignmentID)
        payable {
        if (roots == address(0) || custody == address(0) || governance == address(0)) {
            revert ZeroAddress();
        }
        ROOTS = IRewardRecords(roots);
        CUSTODY = IRewardCustody(custody);
        GOVERNANCE = IRewardGovernance(governance);
        EVIDENCE = IEvidence(CUSTODY.evidence());
        (,,,,,, bool offsetSet,,,,,,,,,) = CUSTODY.assignments(genesisAssignmentID);
        if (!offsetSet) revert TimelineMismatch();
        // a genesis committee over the settlement bound could never be settled: refuse it at deployment, not at the first interval
        if (CUSTODY.assignmentExposures(genesisAssignmentID).length > MAX_MEMBERS) {
            revert CommitteeTooLarge();
        }
        uint64 start = ROOTS.ucTime();
        _segments.push(Segment(genesisAssignmentID, start, 0, false));
        nextStart = start;
        rateCursor = 1;
        available = msg.value;
        if (msg.value != 0) emit Funded(msg.sender, msg.value);
    }

    receive() external payable {
        revert NoDirectPayment();
    }

    /// @notice Add funding. Only value sent here is allocated; forced or unexpected value is surplus.
    function fund() external payable {
        available += msg.value;
        emit Funded(msg.sender, msg.value);
    }

    // --- views -----------------------------------------------------------------------------------

    function segmentCount() external view returns (uint256) {
        return _segments.length;
    }

    function segmentAt(uint256 i) external view returns (Segment memory) {
        return _segments[i];
    }

    /// @notice Native currency the pool owes or has allocated: available funding plus unclaimed operator credits.
    function accounted() public view returns (uint256) {
        return available + totalCredits;
    }

    /// @notice Value held beyond what is allocated (forced transfers); never allocated to rewards.
    function surplus() external view returns (uint256) {
        return address(this).balance - accounted();
    }

    // --- the authenticated timeline --------------------------------------------------------------

    /// @notice Extend the timeline by up to `maxRecords` (at most two) authenticated records, in order, each only once custody has applied it.
    function advanceRecords(uint32 maxRecords) external returns (uint32 processed) {
        if (maxRecords > MAX_RECORDS_PER_CALL) revert TooManyRecords();
        uint64 count = ROOTS.recordCount();
        uint64 applied = CUSTODY.recordCursor();
        while (processed < maxRecords) {
            uint64 i = recordCursor;
            if (i >= count || i >= applied) break;
            RootRecord memory r = ROOTS.recordAt(i);
            if (r.index != i || r.predecessor != lastRecordID) revert RecordOutOfOrder();
            _apply(r);
            lastRecordID = r.recordID;
            recordCursor = i + 1;
            ++processed;
        }
        if (processed == 0) revert NothingToDo();
    }

    /// @dev Accrual ends at the authoritative transition (design section 4.4). An Ack or RecoveryAck of a result custody holds no session
    /// for is foreign: it ends the open owned segment and opens one NONE segment (assignment zero), which accrues nothing; a foreign one
    /// while NONE is open moves nothing. An owned one while NONE is open (reattachment) ends NONE and continues as from an owned segment.
    /// Every transition is at the record's own UC time. Every other kind moves no boundary.
    function _apply(RootRecord memory r) private {
        if (r.kind != RecordKind.Ack && r.kind != RecordKind.RecoveryAck) return;
        // the first two words: Ack (resultID, replacedHRound, ...), RecoveryAck (resultID, recoveryAssignmentID, ...)
        (bytes32 resultID, bytes32 second) = abi.decode(r.data, (bytes32, bytes32));
        uint64 time = r.ucTime;
        (uint8 state, bytes32 successor,,, bytes32 incumbent) = CUSTODY.session(resultID);
        Segment storage last = _segments[_segments.length - 1];
        bool none = !last.ended && last.assignmentID == bytes32(0);
        if (state == 0) {
            if (none) return;
            _end(last, last.assignmentID, time);
            _segments.push(Segment(bytes32(0), time, 0, false));
        } else {
            _end(last, none ? bytes32(0) : incumbent, time);
            if (r.kind == RecordKind.Ack) {
                _segments.push(Segment(successor, time, 0, false));
            } else {
                _segments.push(Segment(successor, time, time, true));
                _segments.push(Segment(second, time, 0, false));
            }
        }
        emit TimelineExtended(r.index, _segments.length);
    }

    /// @dev The latest segment must be `owner`'s and open; it ends at `boundary`, never before what was already rewarded.
    function _end(Segment storage s, bytes32 owner, uint64 boundary) private {
        if (s.ended || s.assignmentID != owner || boundary < s.start) {
            revert TimelineMismatch();
        }
        if (_segments.length - 1 == segmentCursor && boundary < nextStart) {
            revert TimelineMismatch();
        }
        s.end = boundary;
        s.ended = true;
    }

    // --- closing and settling one interval -------------------------------------------------------

    /// @notice Close the next interval and settle all of it. Permissionless ordinary work: the caller chooses neither the endpoint nor the
    /// length. Reverts with `NothingToDo` when no interval can be closed yet.
    function closeInterval() external returns (uint64 start, uint64 end, uint256 budget) {
        Segment storage s = _segments[segmentCursor];
        start = nextStart;
        // a finished (or zero-length) segment hands over to the next one without an interval; an ended NONE segment is skipped whole
        // (it accrues nothing) and an open NONE tail has nothing to close until an owned Ack ends it
        while (true) {
            if (s.assignmentID == bytes32(0)) {
                if (!s.ended) revert NothingToDo();
                start = s.end;
            }
            if (!s.ended || start < s.end) break;
            if (segmentCursor + 1 >= _segments.length) revert TimelineMismatch();
            ++segmentCursor;
            s = _segments[segmentCursor];
            if (s.start != start) revert TimelineMismatch();
        }
        if (start < s.start) revert TimelineMismatch();
        if (!s.ended) {
            // a record that is not read yet can still end the tail; a record of a later root block cannot carry an earlier time
            uint64 count = ROOTS.recordCount();
            if (
                recordCursor != count || CUSTODY.recordCursor() != count
                    || ROOTS.recordTargetCount() != count
            ) revert NotCaughtUp();
        }
        end = _intervalEnd(s, start);
        if (end <= start || end > ROOTS.ucTime()) revert NothingToDo();

        uint128 rate = GOVERNANCE.rewardRateAt(rateCursor);
        uint256 nominal = Math.mulDiv(rate, end - start, RATE_UNITS);
        budget = nominal < available ? nominal : available;
        available -= budget;
        nextStart = end;
        uint256 distributed = budget == 0 ? 0 : _settle(s.assignmentID, budget, end);
        available += budget - distributed; // the dust and unpaid shares, in the same call
        emit IntervalClosed(segmentCursor, start, end, rate, budget, distributed);
    }

    /// @dev The earliest boundary after `start`: the owner's end, the next grid point, the time the next policy snapshot took effect.
    /// Also advances the rate cursor to the snapshot in force at `start`.
    function _intervalEnd(Segment storage s, uint64 start) private returns (uint64 end) {
        end = type(uint64).max;
        if (s.ended) end = s.end;
        uint64 grid = (start / GRID + 1) * GRID;
        if (grid < end) end = grid;
        uint32 count = GOVERNANCE.currentPolicyID();
        uint32 cursor = rateCursor;
        while (cursor < count && GOVERNANCE.snapshotAt(cursor + 1).effectiveTime <= start) {
            ++cursor;
        }
        if (cursor != rateCursor) rateCursor = cursor;
        if (cursor < count) {
            uint64 effective = GOVERNANCE.snapshotAt(cursor + 1).effectiveTime;
            if (effective < end) end = effective;
        }
    }

    function _settle(bytes32 assignmentID, uint256 budget, uint64 end)
        private
        returns (uint256 distributed)
    {
        uint256 count = CUSTODY.assignmentSeatCount(assignmentID);
        bytes32[] memory ids;
        bool compact = count != 0;
        if (!compact) {
            ids = CUSTODY.assignmentExposures(assignmentID);
            count = ids.length;
        }
        uint256 n = count;
        if (n > MAX_MEMBERS) revert CommitteeTooLarge();
        uint64[] memory weights = new uint64[](n);
        address[] memory payees = new address[](n);
        uint256 total;
        for (uint256 i = 0; i < n; ++i) {
            uint64 id;
            uint64 weight;
            address payee;
            if (compact) {
                AssignmentSeat memory m = CUSTODY.assignmentSeat(assignmentID, i);
                id = m.binding.id;
                weight = m.weight;
                payee = m.binding.payee;
            } else {
                (, id,, weight,,,, payee,,) = CUSTODY.exposures(ids[i]);
            }
            total += weight; // every member counts here, so an unpaid share never raises another's
            uint64 from = EVIDENCE.excludedFrom(id);
            if (from != 0 && end >= from) continue;
            weights[i] = weight;
            payees[i] = payee;
        }
        if (total == 0) revert ZeroTotalWeight();
        for (uint256 i = 0; i < n; ++i) {
            uint256 share = Math.mulDiv(budget, weights[i], total);
            if (share == 0) continue;
            credits[payees[i]] += share;
            distributed += share;
            emit Credited(payees[i], share);
        }
        totalCredits += distributed;
    }

    // --- claims ----------------------------------------------------------------------------------

    /// @notice Pay `amount` of the caller's credit to `to`. Effects before the call; a recipient that reverts fails only this claim.
    function claim(uint256 amount, address payable to) external nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        uint256 credit = credits[msg.sender];
        if (amount == 0 || amount > credit) revert InsufficientCredit();
        credits[msg.sender] = credit - amount;
        totalCredits -= amount;
        // The destination is the credit holder's own choice and the amount is bounded by its own credit (effects come first).
        // forge-lint: disable-next-line(unchecked-call, arbitrary-send-eth)
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit Claimed(msg.sender, to, amount);
    }
}

// forge-lint: disable-end
