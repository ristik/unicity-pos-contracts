// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

// All loops are bounded by the generation's committee, offer and pending change limits.
// forge-lint: disable-start(calls-loop, unsafe-typecast, reentrancy-no-eth)
import {VRShared} from "./VRShared.sol";
import {VRLayout} from "./VRLayout.sol";
import {VRC} from "./VRConstants.sol";
import {Member, IVRRecordSource} from "./VRTypes.sol";
import {VRCodec} from "./VRCodec.sol";
import {
    IQuality,
    Quality,
    IQualityPolicy,
    IQualitySeal,
    IQualityAdapter,
    IEconomicPolicy,
    QualityStatus,
    Assessment,
    QualityResult
} from "./Quality.sol";
import {IStakeCustody, ISealHistory, IEvidence} from "../p85/IP85.sol";
import {
    PolicySpec,
    Clock,
    Interval,
    Rate,
    Seat,
    Offer,
    Queue,
    Position,
    Gate,
    Classes,
    QualityEvidence,
    Mode,
    Departure,
    ChangeRef
} from "../p85/quality/QualityTypes.sol";
import {Service} from "../p85/quality/Service.sol";
import {Limits} from "../p85/quality/Limits.sol";

import {QualityRoster} from "./QualityRoster.sol";

/// @notice One durable decision between the authenticated open and finalize calls.
contract QualityGateFacet is VRShared {
    fallback() external {
        Quality.forward(1);
    }

    function initializeQuality(uint8 profile) external {
        Quality.State storage s = Quality.state();
        require(Quality.enabled() && s.spec.profile == 0 && (profile == 1 || profile == 2));
        VRLayout.VRStorage storage v = VRLayout.load();
        s.ack = Clock(v.clock.progress, v.clock.ucTime);
        s.attempt = s.ack;
        s.shardEpoch = 1;
        s.assignmentId = v.lastAcked;
        s.spec.profile = profile;
        _module();
        if (s.policy != address(0)) {
            require(v.committee.length <= v.hookLimits.vMax && v.hookLimits.vMax <= 20);
            IStakeCustody c = IStakeCustody(s.custody);
            s.assignmentId = c.lastAckedAssignment();
            // forge-lint: disable-next-line(unused-return)
            (,, uint64 root, uint64 shard,,,,,,,,,,,,) = c.assignments(s.assignmentId);
            require(root == v.status.knownRootEpoch);
            s.shardEpoch = shard;
            for (uint256 i = 0; i < v.committee.length; ++i) {
                VRLayout.Seat storage a = v.committee[i];
                (uint256 principal, bytes32 lots,) = QualityRoster.lots(c, a.id, a.generation);
                s.principal[a.id] = principal;
                Quality.addPlace(a.id, principal);
                Quality.Waiting storage w = s.waiting[a.id];
                w.complete = Quality.next();
                bytes32 consent = 0;
                if (v.standing.registry != address(0)) {
                    uint64 version = _liveStanding(a.id, a.generation, a.bindingRef, false);
                    consent = v.offers[a.id][version].digest;
                }
                w.fingerprint =
                    keccak256(abi.encode(a.generation, principal, a.bindingRef, consent, lots));
            }
            Limits.Trial memory trial;
            Limits.load(QualityRoster.seats(), s.spec, trial);
        }
        v.acknowledgedDigest = QualityRoster.digest();
    }

    function _module() private {
        VRLayout.VRStorage storage v = VRLayout.load();
        Quality.State storage s = Quality.state();
        PolicySpec memory p;
        p.moduleTag = v.module.moduleTag;
        p.profile = s.spec.profile;
        p.minSeats = uint8(v.committeeLimits.nMin);
        p.maxSeats = uint8(v.committeeLimits.nMax);
        p.regular = Interval(v.module.maxElectionInterval, v.module.maxElectionSeconds);
        p.emergencyMin = Interval(v.emergency.progress, v.emergency.ucTime);
        s.retryService = false;
        s.policy = address(0);
        s.custody = address(0);
        if (p.regular.ucSeconds != 0) {
            s.policy = IQualityAdapter(v.activeModule).ELECTION();
            s.custody = v.module.liabilityHolder;
            s.evidence = IQualityPolicy(s.policy).evidence();
            IEconomicPolicy source = IEconomicPolicy(IQualityPolicy(s.policy).policySource());
            p.policyId = source.currentPolicyID();
            p.economicDigest = source.currentPolicyHash();
            p.turns = p.profile == 1 ? 8 : 64;
            p.turnMin = p.turns / 2;
            p.collectorMin = p.turnMin;
            p.horizonFactor = 2;
            p.gapFactor = 4;
            p.gapOffset = 4;
            p.maxOffers = 20;
            p.maxLots = 1;
            p.bondUnit = IStakeCustody(s.custody).bondUnit();
            p.minBond = IStakeCustody(s.custody).minBond();
            // Only compact governed custody uses the regen13 stake ceiling.
            p.maxVotingStake = v.hookLimits.vMax > 8 ? p.minBond : type(uint128).max;
            p.maxVotes = 65536;
            p.shareCap = Rate(1, 4);
            p.poorRate = Rate(1, 2);
            p.healthyRate = Rate(7, 8);
            p.turnover = Rate(1, 4);
            p.otherPoorMax = 1;
            p.routineDistance = Rate(1, 2);
            p.repairDistance = Rate(2, 3);
            p.firstExclusion = 2;
            p.maxExclusion = 8;
            p.newcomerDeferral = 1;
            Service.validate(p);
        }
        s.spec = p;
    }

    function changedModule() external onlySelf {
        _module();
    }

    function qualityPolicy() external view returns (PolicySpec memory policy) {
        return Quality.state().spec;
    }

    function _installed(uint64 root, uint64 shard) private view returns (bool) {
        VRLayout.VRStorage storage v = VRLayout.load();
        Quality.State storage s = Quality.state();
        if (
            v.pendingPair != 0 || root != v.status.knownRootEpoch || shard != s.shardEpoch
                || v.acknowledgedDigest == 0
        ) return false;
        if (
            s.custody != address(0)
                && IStakeCustody(s.custody).lastAckedAssignment() != s.assignmentId
        ) {
            return false;
        }
        ISealHistory history = ISealHistory(VRC.SEAL_REGISTRY);
        if (history.sealEpoch(root).memberCount != v.committee.length) return false;
        uint256 seen = 0;
        for (uint256 i = 0; i < v.committee.length; ++i) {
            (bytes memory key, uint64 weight) = history.sealMember(root, i);
            bytes32 h = keccak256(key);
            for (uint256 j = 0; j < v.committee.length; ++j) {
                VRLayout.Seat storage a = v.committee[j];
                if (a.weight == weight && h == v.bindings[a.bindingRef].rootKeyHash) {
                    seen |= 1 << j;
                    break;
                }
            }
        }
        return seen == (1 << v.committee.length) - 1;
    }

    function qualityStatus() public view returns (QualityStatus memory status) {
        VRLayout.VRStorage storage v = VRLayout.load();
        Quality.State storage s = Quality.state();
        IVRRecordSource seal = IVRRecordSource(VRC.SEAL_REGISTRY);
        IQualitySeal input = IQualitySeal(VRC.SEAL_REGISTRY);
        // forge-lint: disable-next-line(unused-return)
        (,,,, uint64 root, uint64 shard) = input.qualityContext();
        status.health = v.status.health;
        status.operational = status.health == 0 && s.policy != address(0);
        uint64 count = seal.recordCount();
        status.caughtUp = v.status.recordCursor == count && count == input.recordTargetCount()
            && (s.custody == address(0) || IStakeCustody(s.custody).recordCursor() == count);
        status.acknowledged = _installed(root, shard);
        status.acknowledgedDigest = v.acknowledgedDigest;
        status.openOutput = v.openOutput;
        status.pendingPair = v.pendingPair;
        status.nowClock = Clock(seal.progress(), seal.ucTime());
        status.lastAck = s.ack;
        status.lastAttempt = s.attempt;
        status.regular = s.spec.regular;
        status.emergencyMin = s.spec.emergencyMin;
        (status.dueProgress, status.dueTime) = Service.thresholds(s.ack, s.attempt, status.regular);
        status.policyId = s.spec.policyId;
        status.policyDigest = Quality.digest(s.spec);
    }

    function _path(QualityStatus memory x) private view returns (uint8) {
        if (
            x.health == VRC.INCONSISTENT || !x.caughtUp || !x.acknowledged || x.openOutput != 0
                || x.pendingPair != 0
        ) return 0;
        Quality.State storage s = Quality.state();
        bool due = x.nowClock.progress >= x.dueProgress && x.nowClock.ucTime >= x.dueTime;
        if (x.health != 0) {
            VRLayout.VRStorage storage v = VRLayout.load();
            if (
                (s.policy != address(0) && !due)
                    || uint256(x.nowClock.progress)
                        < uint256(v.watch.epochStartProgress) + VRC.MIN_EPOCH_GAP
            ) return 1;
            for (uint256 i = 0; i < v.pendingIds.length; ++i) {
                VRLayout.Change storage ch = v.changes[v.pendingIds[i]];
                if (ch.state == VRC.CH_SCHEDULED && ch.kind != VRC.K_MODULE_ACTION) return 3;
            }
            return 1;
        }
        if (!x.operational) return 4;
        if (IQualityPolicy(s.policy).openResult() != 0) return 0;
        return due ? 2 : 1;
    }

    function qualityGate(bytes32 origin) external onlySystem locked returns (Gate memory gate) {
        Quality.State storage s = Quality.state();
        VRLayout.VRStorage storage v = VRLayout.load();
        require(msg.data.length == 36 && !s.pending && s.blockNumber != block.number);
        (bool opened, bytes32 real, bytes32 tr, uint64 round, uint64 root, uint64 shard) =
            IQualitySeal(VRC.SEAL_REGISTRY).qualityContext();
        require(opened && real == origin);
        IVRRecordSource seal = IVRRecordSource(VRC.SEAL_REGISTRY);
        v.watch.cachedProgress = seal.progress();
        QualityStatus memory x = qualityStatus();
        if (s.policy == address(0)) {
            if (v.status.health != VRC.INCONSISTENT && v.status.recordCursor == seal.recordCount())
            {
                IQuality(address(this)).stepWatch(v.watch.cachedProgress);
            }
        } else if (
            x.health != VRC.INCONSISTENT && x.caughtUp && x.acknowledged && x.openOutput == 0
                && x.pendingPair == 0 && x.nowClock.progress >= x.dueProgress
                && x.nowClock.ucTime >= x.dueTime
        ) {
            if (x.health == VRC.HEALTHY) {
                IQuality(address(this)).stepWatch(v.watch.cachedProgress);
            } else if (
                uint256(x.nowClock.progress)
                    >= uint256(v.watch.epochStartProgress) + VRC.MIN_EPOCH_GAP
            ) {
                // A failed native reservation yields one full Service attempt.
                // With no native work, use this due gate for Service directly.
                // forge-lint: disable-next-line(unused-return)
                (Member[] memory ms,,) = IQuality(address(this)).nativeTrial();
                if (s.retryService || ms.length == 0) {
                    s.retryService = false;
                    v.status.health = VRC.HEALTHY;
                }
            }
        }
        x.health = v.status.health;
        x.operational = x.health == VRC.HEALTHY && s.policy != address(0);
        uint8 path = _path(x);
        if (path == 2) {
            IQualityPolicy(s.policy).activateQuality(x.nowClock.progress, x.nowClock.ucTime);
            IEconomicPolicy source = IEconomicPolicy(IQualityPolicy(s.policy).policySource());
            s.spec.policyId = source.currentPolicyID();
            s.spec.economicDigest = source.currentPolicyHash();
            // forge-lint: disable-next-line(unused-return)
            (bytes32 id,,,, Seat[] memory old) = IQuality(address(this)).qualityAssignment();
            Queue memory q = IQuality(address(this)).qualityQueue();
            s.frozen = keccak256(abi.encode(id, old, q, IQualityPolicy(s.policy).attemptCursor()));
        }
        gate = Gate(
            path == 2,
            path,
            x.health,
            x.acknowledgedDigest,
            tr,
            root,
            shard,
            round,
            s.policy == address(0) ? 0 : s.spec.profile,
            uint8(v.committee.length),
            x.nowClock,
            Quality.digest(s.spec)
        );
        s.blockNumber = block.number;
        s.origin = origin;
        s.pending = true;
        s.gate = gate;
    }

    function prepared() external view returns (Gate memory gate) {
        Quality.State storage s = Quality.state();
        require(s.blockNumber == block.number && s.pending);
        return s.gate;
    }

    function consumeOrdinary(bytes32 origin) external onlySelf returns (uint8) {
        Quality.State storage s = Quality.state();
        require(
            s.blockNumber == block.number && s.pending && s.origin == origin && !s.gate.required
        );
        s.pending = false;
        IQualitySeal(VRC.SEAL_REGISTRY).recordQualityEntry(origin);
        return s.gate.path;
    }

    function consumed(bytes32 origin) external view returns (bool) {
        Quality.State storage s = Quality.state();
        return s.blockNumber == block.number && !s.pending && s.origin == origin;
    }
}
// forge-lint: disable-end(calls-loop, unsafe-typecast, reentrancy-no-eth)
