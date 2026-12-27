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
import {Delegation} from "../p85/P85Types.sol";

interface IDelegations {
    function delegation(uint64 id, uint64 generation)
        external
        view
        returns (Delegation memory, bytes32, uint64);
}

contract QualityQueueFacet is VRShared {
    fallback() external {
        Quality.forward(2);
    }

    struct NativePlan {
        Seat[] old;
        uint256[] units;
        uint8[] reasons;
        uint256 mask;
        uint256 excluded;
        bool samePrincipal;
        Limits.Base base;
        Limits.Trial trial;
        ChangeRef[] work;
        bool overdue;
    }

    function _trial(NativePlan memory plan, uint256 mask) private pure returns (bool) {
        Limits.Trial memory t = plan.trial;
        Seat[] memory old = plan.old;
        t.n = 0;
        for (uint256 i = 0; i < old.length; ++i) {
            if (mask & (1 << i) != 0) continue;
            t.bit[t.n] = 1 << i;
            t.prior[t.n] = old[i].weight;
            t.units[t.n++] = plan.units[i];
        }
        return Limits.feasible(plan.base, t, mask, old.length - t.n, 0, false);
    }

    /// @dev Both the watchdog and repair must find the same first feasible
    /// overdue target. Start with mandatory bars, never with cached raw votes.
    function _nativePlan() private view returns (NativePlan memory plan) {
        Quality.State storage s = Quality.state();
        Seat[] memory old = QualityRoster.seats();
        plan.old = old;
        plan.units = new uint256[](old.length);
        plan.reasons = new uint8[](old.length);
        plan.samePrincipal = true;
        PolicySpec memory p = s.spec;
        Classes memory empty;
        plan.base = Limits.base(old, p, empty, Mode.Routine, false);
        for (uint256 i = 0; i < old.length; ++i) {
            Seat memory a = old[i];
            uint256 stake = QualityRoster.stake(IStakeCustody(s.custody), a.id, a.generation);
            // Native repair carries installed stake while it remains covered.
            if (stake < a.principal) plan.samePrincipal = false;
            plan.units[i] = Limits.votingUnits(p, stake);
            if (plan.units[i] > a.rawWeight) plan.units[i] = a.rawWeight;
            if (IEvidence(s.evidence).excluded(a.id)) {
                plan.reasons[i] = 1;
                plan.excluded |= 1 << i;
                if (IEvidence(s.evidence).doubleSigned(a.id)) plan.base.lostMask |= 1 << i;
            } else if (stake < p.minBond || plan.units[i] == 0) {
                plan.reasons[i] = 2;
            }
            VRLayout.ConsentState storage consent = VRLayout.load().consent[a.id];
            if (plan.reasons[i] != 0 || consent.firstEligible > consent.current) {
                plan.base.carryMask |= 1 << i;
            }
        }
        uint256 todo = 0;
        for (uint256 i = 0; i < old.length; ++i) {
            if (plan.reasons[i] != 0) todo |= 1 << i;
        }
        while (todo != 0) {
            uint256 best = 0;
            uint256 votes = 0;
            for (uint256 i = 0; i < old.length; ++i) {
                if (todo & (1 << i) != 0 && old[i].weight > votes) {
                    votes = old[i].weight;
                    best = i;
                }
            }
            todo &= ~(1 << best);
            uint256 next = plan.mask | (1 << best);
            if (_trial(plan, next)) plan.mask = next;
            else plan.reasons[best] = 0;
        }
        plan.work = _removals();
        // A later change ID can have an earlier UC deadline at the same progress.
        // Lock the first overdue feasible removal before the normal ordered pass.
        IVRRecordSource seal = IVRRecordSource(VRC.SEAL_REGISTRY);
        uint64 progress = seal.progress();
        uint64 time = seal.ucTime();
        for (uint256 i = 0; i < plan.work.length; ++i) {
            ChangeRef memory change = plan.work[i];
            if (!_overdue(progress, time, change.scheduledAt, change.scheduledTime)) continue;
            (bool found, uint256 pos) = _seatIndex(change.id);
            if (!found) continue;
            // A mandatory departure of this same identity satisfies the change.
            // Test the union once and keep the mandatory reason for custody.
            uint256 next = plan.mask | (1 << pos);
            if (!_trial(plan, next)) continue;
            plan.mask = next;
            plan.overdue = true;
            if (plan.reasons[pos] == 0) plan.reasons[pos] = _removalReason(plan, pos);
            break;
        }
    }

    // A previously infeasible exclusion may fit after another departure.
    function _removalReason(NativePlan memory plan, uint256 pos) private pure returns (uint8) {
        return plan.excluded & (1 << pos) != 0 ? 1 : 3;
    }

    function overdueFeasible() external view onlySelf returns (bool) {
        return _nativePlan().overdue;
    }

    /// @dev The pinned evidence and custody contracts remain readable on failure.
    /// No adapter, policy, applicant or staged binding is consulted here.
    function nativeTrial()
        external
        view
        onlySelf
        returns (Member[] memory members, uint64[] memory removed, uint8[] memory reasons)
    {
        NativePlan memory plan = _nativePlan();
        Seat[] memory old = plan.old;
        reasons = plan.reasons;
        uint256 mask = plan.mask;
        Limits.Trial memory t = plan.trial;
        ChangeRef[] memory work = plan.work;
        for (uint256 i = 0; i < work.length; ++i) {
            (bool found, uint256 pos) = _seatIndex(work[i].id);
            if (!found || reasons[pos] != 0) continue;
            uint256 next = mask | (1 << pos);
            if (_trial(plan, next)) {
                mask = next;
                reasons[pos] = _removalReason(plan, pos);
            }
        }
        // An unchanged committee can carry corrective governance even after
        // a limits revision. Never relax the range for a removal trial.
        if (mask == 0 && plan.samePrincipal && _hasBoundaryWork()) {
            plan.base.minSeats = plan.base.maxSeats = old.length;
        }
        // An exclusion alone cannot bind a native output. Prove a matching
        // removal or other scheduled work before reserving anything.
        bool binds = _hasBoundaryWork();
        for (uint256 i = 0; i < work.length && !binds; ++i) {
            (bool present, uint256 pos) = _seatIndex(work[i].id);
            binds = present && reasons[pos] != 0;
        }
        if (!binds || !_trial(plan, mask)) {
            return (new Member[](0), new uint64[](0), reasons);
        }
        members = new Member[](t.n);
        removed = new uint64[](old.length - t.n);
        uint256 k = 0;
        for (uint256 i = 0; i < old.length; ++i) {
            if (reasons[i] != 0) {
                removed[i - k] = old[i].id;
                continue;
            }
            Member memory m = _seatMember(VRLayout.load().committee[i]);
            m.weight = uint64(t.votes[k]);
            m.rawWeight = uint64(t.raw[k]);
            members[k++] = m;
        }
    }

    // A recovered committee can carry genesis exposure references. Custody
    // verifies the fresh reservation independently of membership equality.
    function _unchanged(Seat[] memory old, QualityResult calldata r) private pure returns (bool) {
        if (
            r.mode != uint8(Mode.Routine) || old.length != r.primary.length
                || old.length != r.departures.length
        ) return false;
        for (uint256 i = 0; i < old.length; ++i) {
            if (r.departures[i] != 0) return false;
            Seat memory a = old[i];
            Seat calldata b = r.primary[i];
            // Compare all static fields except the fresh exposure digest.
            bool same;
            assembly ("memory-safe") {
                let tmp := mload(0x40)
                calldatacopy(tmp, b, 288)
                same := and(
                    eq(keccak256(a, 288), keccak256(tmp, 288)),
                    eq(mload(add(a, 320)), calldataload(add(b, 320)))
                )
            }
            if (!same) return false;
        }
        return true;
    }

    function checkLimits(QualityResult calldata r) external view returns (bool) {
        Seat[] memory old = QualityRoster.seats();
        PolicySpec memory p = r.policy;
        VRLayout.VRStorage storage v = VRLayout.load();
        if (
            r.authority == 2 && v.outputs[r.resultId].native
                && v.outputChanges[r.resultId].length != 0
                && (old.length < p.minSeats || old.length > p.maxSeats) && _unchanged(old, r)
        ) {
            // The committed policy remains unchanged. Only the local range
            // predicate admits O, after binding real scheduled work.
            p.minSeats = p.maxSeats = uint8(old.length);
        }
        return Limits.checkProven(
            p,
            old,
            r.primary,
            r.recovery,
            r.classes,
            Mode(r.mode),
            r.departures,
            r.authority == 1,
            r.doubleSigned,
            r.excluded
        );
    }

    function _offer(uint64 id) private view returns (Offer memory a, bool excluded) {
        Quality.State storage s = Quality.state();
        Quality.Waiting storage w = s.waiting[id];
        VRLayout.VRStorage storage v = VRLayout.load();
        a.id = id;
        a.removals = w.removals;
        a.eligibleProgress = w.eligibleProgress;
        a.eligibleTime = w.eligibleTime;
        a.completeAt = w.complete;
        a.deferNext = w.deferUntil > s.evaluations;
        if (s.custody == address(0)) return (a, excluded);
        IStakeCustody c = IStakeCustody(s.custody);
        // forge-lint: disable-next-line(unused-return)
        (,, bytes32 current, bytes32 staged, uint64 gen,,,, bool retiring) = c.positions(id);
        a.generation = gen;
        a.exitPending = retiring;
        if (retiring) a.exitAt = w.exit;
        (a.principal, a.lotsDigest,) = QualityRoster.lots(c, id, gen);
        excluded = IEvidence(s.evidence).excluded(id);
        // forge-lint: disable-next-line(unused-return)
        (Delegation memory d, bytes32 hash,) = IDelegations(s.policy).delegation(id, gen);
        bytes32 rk = keccak256(d.rootKey);
        bytes32 ek = keccak256(d.evmKey);
        (uint64 owner, uint8 role) = c.keyOwner(ek);
        VRLayout.Identity storage identity = v.identities[id];
        bytes32 ref = _ref(d.rootNodeID, rk, d.evmNodeID, ek, d.operatorPayee);
        (bool seated, uint256 index) = _seatIndex(id);
        a.bindingRef = seated ? v.committee[index].bindingRef : ref;
        // A signed delegation and the independently authorized VR binding must agree.
        if (seated && ref == identity.stagedRef && !retiring) a.bindingRef = ref;
        if (
            hash == 0 || a.bindingRef != ref || owner != id || role != 2
                || (rk != current && rk != staged)
                || (ref != identity.currentRef && ref != identity.stagedRef) || w.cancelled
                || excluded || (retiring && !seated) || a.principal < s.spec.minBond
                || a.principal < s.spec.bondUnit
        ) return (a, excluded);
        if (v.standing.registry != address(0)) {
            // Match _captureStanding. A resume can stage the identical binding
            // while firstEligible has already revoked the installed version.
            uint64 version = _liveStanding(id, gen, ref, true);
            if (version == 0) version = _liveStanding(id, gen, ref, false);
            if (version == 0) return (a, excluded);
            a.consentDigest = v.offers[id][version].digest;
        }
        a.eligible = true;
    }

    function qualityOffer(uint64 id)
        external
        view
        returns (bool known, Offer memory offer, uint8 marks)
    {
        Quality.State storage s = Quality.state();
        Quality.Waiting storage w = s.waiting[id];
        known = VRLayout.load().identities[id].owner != address(0) || w.removals != 0;
        if (known) {
            (offer,) = _offer(id);
            marks = Quality.marks(w, offer.generation);
            if (!offer.exitPending) marks &= 1;
            if (s.place[id] == 0) offer.eligible = false;
        }
    }

    /// @dev The policy callback denotes an authenticated application, never a timer.
    function refreshOffer(uint64 id) external {
        Quality.State storage s = Quality.state();
        require(msg.sender == s.policy || msg.sender == s.custody || msg.sender == address(this));
        Quality.Waiting storage w = s.waiting[id];
        if (msg.sender == s.policy && w.cancelled) {
            IVRRecordSource seal = IVRRecordSource(VRC.SEAL_REGISTRY);
            require(seal.progress() >= w.eligibleProgress && seal.ucTime() >= w.eligibleTime);
            w.cancelled = false;
        }
        (Offer memory a,) = _offer(id);
        if (!a.eligible) {
            IQuality(address(this)).placeOffer(id, 0);
            return;
        }
        IQuality(address(this)).placeOffer(id, a.principal);
        if (!a.exitPending) {
            delete w.exit;
            w.marks &= 1;
        }
        bytes32 h = keccak256(
            abi.encode(a.generation, a.principal, a.bindingRef, a.consentDigest, a.lotsDigest)
        );
        if (w.fingerprint != h) {
            w.fingerprint = h;
            w.complete = Quality.next();
        }
    }

    function qualityQueue() external view returns (Queue memory queue) {
        Quality.State storage s = Quality.state();
        if (s.policy != address(0)) {
            uint32 n = uint32(s.places.length);
            require(n <= 20);
            queue.offers = new Offer[](n);
            for (uint32 i = 0; i < n; ++i) {
                uint64 id = s.places[i];
                (Offer memory a, bool excluded) = _offer(id);
                (bool seated, uint256 index) = _seatIndex(id);
                if (seated) {
                    if (!a.eligible || a.exitPending) {
                        // An installed obligation survives a paused or superseded bid.
                        a.bindingRef = VRLayout.load().committee[index].bindingRef;
                        uint64 version = VRLayout.load().consent[id].current;
                        a.consentDigest = VRLayout.load().offers[id][version].digest;
                    }
                    if (excluded) queue.excluded |= uint16(1 << index);
                    if (a.principal < s.spec.minBond || a.principal < s.spec.bondUnit) {
                        queue.underbonded |= uint16(1 << index);
                    }
                }
                uint256 j = i;
                while (j > 0 && queue.offers[j - 1].id > id) {
                    queue.offers[j] = queue.offers[j - 1];
                    --j;
                }
                queue.offers[j] = a;
            }
        }
        queue.removals = _removals();
    }

    function _removals() private view returns (ChangeRef[] memory refs) {
        VRLayout.VRStorage storage v = VRLayout.load();
        refs = new ChangeRef[](4);
        uint256 count = 0;
        for (uint256 i = 0; i < v.pendingIds.length; ++i) {
            uint64 id = v.pendingIds[i];
            VRLayout.Change storage ch = v.changes[id];
            if (ch.kind != VRC.K_FORCE_REMOVE || ch.state != VRC.CH_SCHEDULED) continue;
            uint256 j = count++;
            while (
                j > 0
                    && (refs[j - 1].scheduledAt > ch.scheduledAt
                        || (refs[j - 1].scheduledAt == ch.scheduledAt && refs[j - 1].changeId > id))
            ) {
                refs[j] = refs[j - 1];
                --j;
            }
            refs[j] = ChangeRef(id, _frId(id), ch.scheduledAt, v.scheduledTime[id], ch.payloadHash);
        }
        assembly ("memory-safe") { mstore(refs, count) }
    }
}
// forge-lint: disable-end(calls-loop, unsafe-typecast, reentrancy-no-eth)
