// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

// Frozen regen13 ABI. The host authenticates the TR and the assignment preimages.
// Rows, masks and departures always use the acknowledged order, not offer order.
struct Clock {
    uint64 progress;
    uint64 ucTime;
}

struct Interval {
    uint64 rounds;
    uint64 ucSeconds;
}

struct Rate {
    uint16 num;
    uint16 den;
}

struct PolicySpec {
    uint32 policyId;
    bytes32 moduleTag;
    bytes32 economicDigest;
    uint8 profile;
    uint8 turns;
    uint8 collectorMin;
    uint8 turnMin;
    uint8 horizonFactor;
    uint8 gapFactor;
    uint8 gapOffset;
    Interval regular;
    Interval emergencyMin;
    uint8 minSeats;
    uint8 maxSeats;
    uint8 maxOffers;
    uint8 maxLots;
    uint128 bondUnit;
    uint128 minBond;
    uint128 maxVotingStake;
    uint64 maxVotes;
    Rate shareCap;
    Rate poorRate;
    Rate healthyRate;
    Rate turnover;
    uint8 otherPoorMax;
    Rate routineDistance;
    Rate repairDistance;
    uint8 firstExclusion;
    uint8 maxExclusion;
    uint8 newcomerDeferral;
}

struct Gate {
    bool required;
    uint8 path;
    uint8 health;
    bytes32 acknowledgedDigest;
    bytes32 trHash;
    uint64 rootEpoch;
    uint64 shardEpoch;
    uint64 authorizedRound;
    uint8 profile;
    uint8 n;
    Clock nowClock;
    bytes32 policyDigest;
}

struct QualityRow {
    uint16 inclusions;
    uint16 lowerNum;
    uint16 lowerDen;
    uint16 upperNum;
    uint16 upperDen;
    uint8 rootTurns;
    uint8 rootSuccesses;
    uint32 nextCollectorWeight;
    uint8 evmTurns;
    uint8 evmSuccesses;
}

struct QualityEvidence {
    bytes32 origin;
    bytes32 trHash;
    bytes32 statHash;
    uint64 authorizedRound;
    uint8 profile;
    uint64 rootEpoch;
    uint64 shardEpoch;
    uint64 observationRound;
    bytes32 assignmentDigest;
    uint8 n;
    uint16 samples;
    uint64 collectorWeight;
    /// Bit i is row i. Zero, or the members that suffice although the healthy ones don't.
    uint16 counted;
    QualityRow[] rows;
}

struct Classes {
    uint16 healthy;
    uint16 poor;
    uint16 unmeasured;
    uint16 silent;
    uint16 poorVotes;
    uint16 poorRoot;
    uint16 poorEvm;
}

struct Seat {
    uint64 id;
    uint64 generation;
    uint64 weight;
    uint64 rawWeight;
    bytes32 rootNodeWord;
    bytes32 rootKeyHash;
    bytes32 evmNodeWord;
    bytes32 evmKeyHash;
    address payee;
    bytes32 exposureDigest;
    uint256 principal;
}

struct Position {
    uint64 blockNumber;
    uint64 counter;
}

struct Offer {
    uint64 id;
    uint64 generation;
    uint256 principal;
    bytes32 bindingRef;
    bytes32 consentDigest;
    bytes32 lotsDigest;
    Position completeAt;
    bool eligible;
    bool exitPending;
    Position exitAt;
    uint64 removals;
    uint256 eligibleProgress;
    uint256 eligibleTime;
    bool deferNext;
}

struct ChangeRef {
    uint64 changeId;
    uint64 id;
    uint64 scheduledAt;
    uint64 scheduledTime;
    bytes32 payloadHash;
}

struct Queue {
    Offer[] offers;
    ChangeRef[] removals;
    uint16 excluded;
    uint16 underbonded;
}

enum Mode {
    Hold,
    Routine,
    EmergencyRepair
}
enum Departure {
    Retained,
    EvidenceExclusion,
    BondIneligible,
    GovernanceRemoval,
    PoorService,
    VoluntaryExit,
    HigherBid,
    AuthorizedRebinding
}
enum Reason {
    Reserved,
    Hold,
    NoChange,
    Infeasible,
    ReservationFailed
}

// Selection precedes the atomic lock. The integration layer resolves each index
// into the frozen offer and attaches the actual binding and exposure at lock time.
struct Pick {
    uint8 offerIndex;
    uint64 rawWeight;
    uint64 weight;
}

struct Decision {
    Mode mode;
    Reason reason;
    Classes classes;
    uint8[] departures;
    Pick[] primary;
    bytes32 evidenceDigest;
    bytes32 queueDigest;
    bytes32 policyDigest;
    uint128 resume; // local policy progress, never part of a quality assessment
}
error InvalidPolicy();
error InvalidEvidence();
error InvalidSnapshot();
