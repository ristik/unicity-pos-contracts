// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {
    Gate,
    Clock,
    Interval,
    PolicySpec,
    Classes,
    QualityEvidence,
    Queue,
    Offer,
    Seat,
    Position
} from "../p85/quality/QualityTypes.sol";
import {Member} from "./VRTypes.sol";

struct Assessment {
    uint64 attempt;
    bytes32 resultId;
    bytes32 predecessor;
    Clock evaluatedAt;
    uint32 policyId;
    bytes32 policyDigest;
    bytes32 evidenceDigest;
    bytes32 queueDigest;
    uint8 mode;
    uint8 outcome;
    uint8 reason;
    Classes classes;
    uint8[] departures;
}

struct QualityResult {
    uint8 version;
    uint8 authority;
    uint8 mode;
    bytes32 resultId;
    bytes32 predecessor;
    uint64 attempt;
    bytes32 origin;
    bytes32 trHash;
    bytes32 statHash;
    bytes32 acknowledgedDigest;
    bytes32 evidenceDigest;
    bytes32 queueDigest;
    PolicySpec policy;
    bytes32 policyDigest;
    uint16 excluded;
    uint16 doubleSigned;
    Classes classes;
    uint8[] departures;
    Seat[] primary;
    Seat[] recovery;
    bytes32 baseSnapshot;
    bytes32 baseChanges;
}

struct QualityStatus {
    uint8 health;
    bool operational;
    bool caughtUp;
    bool acknowledged;
    bytes32 acknowledgedDigest;
    bytes32 openOutput;
    bytes32 pendingPair;
    Clock nowClock;
    Clock lastAck;
    Clock lastAttempt;
    uint256 dueProgress;
    uint256 dueTime;
    Interval regular;
    Interval emergencyMin;
    uint32 policyId;
    bytes32 policyDigest;
}

interface IModuleContext {
    function moduleContext(bytes32 origin, uint64 p, uint64 t) external view returns (bytes memory);
}

interface IQuality {
    function sameAuthority(uint64 id, bytes32 ref) external view returns (bool);
    function scheduledBoundary() external view returns (bool);
    function overdueFeasible() external view returns (bool);
    function nativeTrial() external view returns (Member[] memory, uint64[] memory, uint8[] memory);
    function changedModule() external;
    function initializeQuality(uint8 profile) external;
    function consumed(bytes32 origin) external view returns (bool);
    function qualityGate(bytes32 origin) external returns (Gate memory gate);
    function electWithQuality(bytes32 origin, QualityEvidence calldata evidence)
        external
        returns (uint8 outcome);
    function qualityStatus() external view returns (QualityStatus memory status);
    function selectionChanges() external view returns (uint16 moved, uint16 excluded, uint32 marks);
    function qualityPolicy() external view returns (PolicySpec memory policy);
    function lastAssessment()
        external
        view
        returns (
            bool exists,
            Assessment memory assessment,
            QualityEvidence memory evidence,
            Seat[] memory evaluatedSeats,
            Queue memory evaluatedQueue
        );
    function qualityAssignment()
        external
        view
        returns (
            bytes32 assignmentId,
            uint64 rootEpoch,
            uint64 shardEpoch,
            bytes32 assignmentDigest,
            Seat[] memory seats
        );
    function qualityQueue() external view returns (Queue memory queue);
    function qualityOffer(uint64 id)
        external
        view
        returns (bool known, Offer memory offer, uint8 marks);
    function qualityOutput(bytes32 resultId)
        external
        view
        returns (bool exists, QualityResult memory result);
    function prepared() external view returns (Gate memory gate);
    function refreshOffer(uint64 id) external;
    function placeOffer(uint64 id, uint256 principal) external;
    function releaseOffers(bytes32 rid) external;
    function liveCount() external view returns (uint32);
    function liveIndexAt(uint32 i) external view returns (uint64);
    function isIndexed(uint64 id) external view returns (bool);
    function requestExit(uint64 id) external;
    function finishQuality(bytes32 rid) external;
    function updateQuality(bytes32 rid, bool recovered, uint64 epoch) external;
    function stepQuality(bytes32 origin, QualityEvidence calldata e) external;
    function stepWatch(uint64 progress) external;
    function stepReady(bytes32 rid) external;
    function deferNewcomers(bytes32 rid) external;
    function startQuality(
        bytes32 rid,
        Member[] calldata primary,
        Assessment calldata a,
        bytes32 stat
    ) external;

    function consumeOrdinary(bytes32 origin) external returns (uint8);
    function enoughHold(uint128 minimum) external view returns (bool);
    function checkLimits(QualityResult calldata r) external view returns (bool);
}

interface IQualityPolicy {
    function maxVotingStake() external view returns (uint128);
    function activateQuality(uint64 p, uint64 t) external;
    function policySource() external view returns (address);
    function openResult() external view returns (bytes32);
    function attemptCursor() external view returns (uint64);
    function lastAttemptResult() external view returns (bytes32);
    function attemptProgress() external view returns (uint64);
    function attemptTime() external view returns (uint64);
    function liveCount() external view returns (uint32);
    function liveIndexAt(uint32 i) external view returns (uint64);
    function evidence() external view returns (address);
}

interface IEconomicPolicy {
    function currentPolicyID() external view returns (uint32);
    function currentPolicyHash() external view returns (bytes32);
}

interface IQualityAdapter {
    function ELECTION() external view returns (address);
    function electWithQuality(bytes calldata context, QualityEvidence calldata evidence)
        external
        returns (bytes memory);
    function reservedMembers(bytes32 rid) external view returns (Member[] memory);
    function minEmergencyInterval() external view returns (uint64, uint64);
}

interface IQualitySeal {
    function recordQualityEntry(bytes32 origin) external;
    function qualityContext()
        external
        view
        returns (
            bool opened,
            bytes32 origin,
            bytes32 trHash,
            uint64 authorizedRound,
            uint64 rootEpoch,
            uint64 shardEpoch
        );
    function recordTargetCount() external view returns (uint64);
}

/// @dev One storage namespace shared by all immutable registry facets. Never
/// use transient storage for a decision consumed by a separate system call.
library Quality {
    bytes32 constant SLOT = keccak256("unicity.vr.quality.storage.v1");
    bytes32 constant POS = keccak256("unicity.vr.pos-p85.v1");

    struct Waiting {
        Position complete;
        Position exit;
        bytes32 fingerprint;
        uint64 removals;
        uint256 eligibleProgress;
        uint256 eligibleTime;
        bool cancelled;
        uint64 deferUntil;
        uint64 measuredGeneration;
        uint8 marks; // bit 0 silent, bit 1 waiting for a replacement
    }

    function marks(Waiting storage w, uint64 generation) internal view returns (uint8) {
        return w.measuredGeneration == generation ? w.marks : 0;
    }

    struct State {
        address[4] facets;
        bytes32[4] hashes;
        address policy;
        address custody;
        address evidence;
        mapping(bytes32 => uint8[]) nativeReasons;
        uint64 shardEpoch;
        uint64 counter;
        uint64 evaluations;
        bytes32 assignmentId;
        Clock ack;
        Clock attempt;
        uint256 blockNumber;
        bytes32 origin;
        bool pending;
        Gate gate;
        bytes32 frozen;
        PolicySpec spec;
        mapping(uint64 => Waiting) waiting;
        mapping(uint64 => uint256) principal;
        bytes latest;
        mapping(bytes32 => bytes) results;
        mapping(bytes32 => bytes32) origins;
        mapping(bytes32 => bytes32) trHashes;
        mapping(bytes32 => bytes32) primaryDigest;
        mapping(bytes32 => Clock) acknowledged;
        // Election capacity is independent of the number of funded positions.
        uint64[] places;
        mapping(uint64 => uint32) place;
        mapping(uint64 => uint256) bid;
        mapping(uint64 => bytes32) protectedBy;
        bool retryService;
        uint16 moved;
        uint16 evaluatedExclusions;
        // The first PoS unit survives a switch to a module without stakes.
        uint128 fixedBondUnit;
    }

    function state() internal pure returns (State storage s) {
        bytes32 slot = SLOT;
        assembly ("memory-safe") { s.slot := slot }
    }

    function enabled() internal view returns (bool) {
        return state().facets[0] != address(0);
    }

    function facet(uint256 i) internal view returns (address target) {
        State storage s = state();
        target = s.facets[i];
        require(target != address(0) && target.codehash == s.hashes[i], "quality facet");
    }

    function forward(uint256 i) internal {
        run(facet(i));
    }

    function run(address target) internal {
        // forge-lint: disable-next-line(controlled-delegatecall)
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, 0, calldatasize())
            let ok := delegatecall(gas(), target, ptr, calldatasize(), 0, 0)
            returndatacopy(ptr, 0, returndatasize())
            if iszero(ok) { revert(ptr, returndatasize()) }
            return(ptr, returndatasize())
        }
    }

    function digest(PolicySpec memory p) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), p));
    }

    function queueDigest(Queue memory q) internal pure returns (bytes32) {
        return keccak256(abi.encode(keccak256("unicity.vr.queue.v1"), q));
    }

    event LiveIndexChanged(uint64 indexed id, bool included);

    function addPlace(uint64 id, uint256 principal) internal {
        State storage s = state();
        s.bid[id] = principal;
        if (s.place[id] != 0) return;
        s.places.push(id);
        // forge-lint: disable-next-line(unsafe-typecast)
        s.place[id] = uint32(s.places.length);
        emit LiveIndexChanged(id, true);
    }

    function dropPlace(uint64 id) internal {
        State storage s = state();
        uint32 pos = s.place[id];
        if (pos == 0) return;
        uint64 last = s.places[s.places.length - 1];
        s.places[pos - 1] = last;
        s.place[last] = pos;
        s.places.pop();
        delete s.place[id];
        delete s.bid[id];
        delete s.waiting[id].complete;
        delete s.waiting[id].fingerprint;
        emit LiveIndexChanged(id, false);
    }

    function next() internal returns (Position memory) {
        require(block.number <= type(uint64).max);
        // The preceding check bounds the block number.
        // forge-lint: disable-next-line(unsafe-typecast)
        return Position(uint64(block.number), ++state().counter);
    }
}
