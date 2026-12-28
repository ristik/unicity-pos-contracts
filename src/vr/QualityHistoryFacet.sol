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

contract QualityHistoryFacet is VRShared {
    error IndexFull();

    function selectionChanges()
        external
        view
        returns (uint16 moved, uint16 excluded, uint32 marks)
    {
        Quality.State storage s = Quality.state();
        VRLayout.Seat[] storage seats = VRLayout.load().committee;
        for (uint256 i = 0; i < seats.length; ++i) {
            VRLayout.Seat storage seat = seats[i];
            uint8 flags = Quality.marks(s.waiting[seat.id], seat.generation);
            if (flags & 1 != 0) marks |= uint32(1 << i);
            if (flags & 2 != 0) marks |= uint32(1 << (i + 16));
        }
        return (s.moved, s.evaluatedExclusions, marks);
    }

    function liveCount() external view returns (uint32) {
        return uint32(Quality.state().places.length);
    }

    function liveIndexAt(uint32 i) external view returns (uint64) {
        return Quality.state().places[i];
    }

    function isIndexed(uint64 id) external view returns (bool) {
        return Quality.state().place[id] != 0;
    }

    /// @dev The caller checked the offer in full. Neither displacement nor
    /// reclamation touches custody, consent, retirement or the frozen result.
    function placeOffer(uint64 id, uint256 principal) external {
        Quality.State storage s = Quality.state();
        require(msg.sender == address(this) || (principal == 0 && msg.sender == s.policy));
        VRLayout.VRStorage storage v = VRLayout.load();
        if (principal == 0) {
            delete s.waiting[id].complete;
            delete s.waiting[id].fingerprint;
            (bool seated,) = _seatIndex(id);
            if (!seated && s.protectedBy[id] == 0) Quality.dropPlace(id);
            return;
        }
        if (s.place[id] == 0 && s.places.length >= v.hookLimits.vMax) {
            uint64 victim = 0;
            for (uint256 i = 0; i < s.places.length; ++i) {
                uint64 other = s.places[i];
                if (s.protectedBy[other] != 0 || s.bid[other] >= principal) continue;
                (bool seated,) = _seatIndex(other);
                if (seated) continue;
                if (
                    victim == 0 || s.bid[other] < s.bid[victim]
                        || (s.bid[other] == s.bid[victim]
                            && s.waiting[other].complete.counter
                                > s.waiting[victim].complete.counter)
                ) victim = other;
            }
            if (victim == 0) revert IndexFull();
            Quality.dropPlace(victim);
        }
        Quality.addPlace(id, principal);
    }

    /// @dev Keep an offered seat pinned through Ack and Boundary, including
    /// a retirement while the reservation is unresolved.
    function releaseOffers(bytes32 rid) external onlySelf {
        Quality.State storage s = Quality.state();
        for (uint256 i = s.places.length; i > 0; --i) {
            uint64 id = s.places[i - 1];
            if (s.protectedBy[id] == rid) delete s.protectedBy[id];
            if (s.waiting[id].complete.counter != 0) continue;
            (bool seated,) = _seatIndex(id);
            if (!seated) Quality.dropPlace(id);
        }
    }

    function lastAssessment()
        external
        view
        returns (
            bool exists,
            Assessment memory assessment,
            QualityEvidence memory evidence,
            Seat[] memory evaluatedSeats,
            Queue memory evaluatedQueue
        )
    {
        bytes memory raw = Quality.state().latest;
        if (raw.length != 0) {
            (assessment, evidence, evaluatedSeats, evaluatedQueue) =
                abi.decode(raw, (Assessment, QualityEvidence, Seat[], Queue));
            exists = true;
        }
    }

    function qualityOutput(bytes32 resultId)
        external
        view
        returns (bool exists, QualityResult memory result)
    {
        Quality.State storage s = Quality.state();
        if (VRLayout.load().outputs[resultId].outputCommit != 0 && s.results[resultId].length != 0)
        {
            result = abi.decode(s.results[resultId], (QualityResult));
            exists = true;
        }
    }

    function _snapshot(bytes32 rid, Member[] memory ms)
        private
        view
        returns (QualityResult memory r)
    {
        Quality.State storage s = Quality.state();
        VRLayout.VRStorage storage v = VRLayout.load();
        VRLayout.Output storage o = v.outputs[rid];
        r.version = 1;
        r.mode = 1;
        r.resultId = rid;
        r.predecessor = o.predecessor;
        r.attempt = o.attempt;
        r.origin = s.origins[rid];
        r.trHash = s.trHashes[rid];
        r.acknowledgedDigest = v.acknowledgedDigest;
        r.policy = s.spec;
        r.policyDigest = Quality.digest(r.policy);
        r.recovery = QualityRoster.seats();
        if (s.custody != address(0)) {
            IEvidence evidence = IEvidence(s.evidence);
            for (uint256 i = 0; i < r.recovery.length; ++i) {
                uint64 id = r.recovery[i].id;
                if (!evidence.excluded(id)) continue;
                r.excluded |= uint16(1 << i);
                if (evidence.doubleSigned(id)) r.doubleSigned |= uint16(1 << i);
            }
        }
        bytes32 assignment = keccak256(abi.encode(keccak256("unicity.p85.primary-assignment"), rid));
        r.primary = new Seat[](ms.length);
        for (uint256 i = 0; i < ms.length; ++i) {
            Member memory m = ms[i];
            uint256 principal = s.custody == address(0)
                ? 0
                : IStakeCustody(s.custody).assignmentPrincipal(assignment, m.id);
            r.primary[i] = Seat(
                m.id,
                m.generation,
                m.weight,
                m.rawWeight,
                m.rootNodeWord,
                m.rootKeyHash,
                m.evmNodeWord,
                m.evmKeyHash,
                m.payee,
                m.exposureDigest,
                principal
            );
        }
    }

    function startQuality(
        bytes32 rid,
        Member[] calldata primary,
        Assessment calldata a,
        bytes32 stat
    ) external onlySelf {
        Quality.State storage s = Quality.state();
        QualityResult memory r = _snapshot(rid, primary);
        r.authority = 1;
        r.mode = a.mode;
        r.statHash = stat;
        r.evidenceDigest = a.evidenceDigest;
        r.queueDigest = a.queueDigest;
        r.classes = a.classes;
        r.departures = a.departures;
        require(IQuality(address(this)).checkLimits(r));
        s.results[rid] = abi.encode(r);
        s.primaryDigest[rid] = VRCodec.membersDigest(primary);
        for (uint256 i = 0; i < primary.length; ++i) {
            s.protectedBy[primary[i].id] = rid;
        }
    }

    function _other(bytes32 rid, VRLayout.Output storage o)
        private
        view
        returns (QualityResult memory r)
    {
        VRLayout.Seat[] storage seats = VRLayout.load().outputSeats[rid];
        Member[] memory ms = new Member[](seats.length);
        for (uint256 i = 0; i < ms.length; ++i) {
            ms[i] = _seatMember(seats[i]);
        }
        r = _snapshot(rid, ms);
        r.authority = o.native ? 2 : o.moduleTag == keccak256("unicity.vr.poa.v1") ? 3 : 4;
        r.departures = new uint8[](r.recovery.length);
        uint256 j = 0;
        for (uint256 i = 0; i < r.recovery.length; ++i) {
            Seat memory old = r.recovery[i];
            while (j < r.primary.length && r.primary[j].id < old.id) ++j;
            if (j == r.primary.length || r.primary[j].id != old.id) r.departures[i] = 3;
            else if (!Limits.same(old, r.primary[j])) r.departures[i] = 7;
        }
        // A parameter result is the committee in force with no departure. It takes no service decision, so no limit judges it.
        if (Quality.state().custody != address(0) && !_parameterResult(rid)) {
            r.departures = Quality.state().nativeReasons[rid];
            require(o.native && IQuality(address(this)).checkLimits(r));
        }
    }

    function finishQuality(bytes32 rid) external onlySelf {
        Quality.State storage s = Quality.state();
        VRLayout.Output storage o = VRLayout.load().outputs[rid];
        QualityResult memory r;
        if (s.results[rid].length == 0) {
            r = _other(rid, o);
        } else {
            require(o.membersDigest == s.primaryDigest[rid]);
            r = abi.decode(s.results[rid], (QualityResult));
            require(o.attempt == r.attempt && o.predecessor == r.predecessor);
        }
        r.baseChanges = o.changesDigest;
        r.baseSnapshot = o.snapshotDigest;
        bytes32 digest = keccak256(abi.encode(keccak256("unicity.vr.quality-result.v1"), r));
        o.policyDigest = r.policyDigest;
        o.snapshotDigest =
            keccak256(abi.encode(keccak256("unicity.vr.snapshot.v2"), r.baseSnapshot, digest));
        o.changesDigest = keccak256(
            abi.encode(
                keccak256("unicity.vr.changes.v2"), r.baseChanges, r.authority, r.mode, r.departures
            )
        );
        s.results[rid] = abi.encode(r);
    }

    function deferNewcomers(bytes32 rid) external onlySelf {
        Quality.State storage s = Quality.state();
        if (s.results[rid].length == 0) return;
        QualityResult memory r = abi.decode(s.results[rid], (QualityResult));
        if (r.authority != 1) return;
        uint256 j = 0;
        for (uint256 i = 0; i < r.primary.length; ++i) {
            uint64 id = r.primary[i].id;
            while (j < r.recovery.length && r.recovery[j].id < id) ++j;
            if (j == r.recovery.length || id != r.recovery[j].id) {
                s.waiting[id].deferUntil = s.evaluations + 1;
            }
        }
    }

    function updateQuality(bytes32 rid, bool recovered, uint64 epoch) external onlySelf {
        Quality.State storage s = Quality.state();
        VRLayout.VRStorage storage v = VRLayout.load();
        require(v.status.knownRootEpoch == epoch);
        if (!recovered) {
            QualityResult memory r = abi.decode(s.results[rid], (QualityResult));
            for (uint256 i = 0; i < r.primary.length; ++i) {
                // Accumulate across native changes until Service actually evaluates.
                if (
                    i >= r.recovery.length || r.primary[i].id != r.recovery[i].id
                        || r.primary[i].generation != r.recovery[i].generation
                        || r.departures[i] == uint8(Departure.AuthorizedRebinding)
                ) {
                    s.moved |= uint16(1 << i);
                }
                s.principal[r.primary[i].id] = r.primary[i].principal;
            }
            for (uint256 i = 0; i < r.recovery.length; ++i) {
                uint64 id = r.recovery[i].id;
                if (r.departures[i] == 0 || r.departures[i] == uint8(Departure.AuthorizedRebinding))
                {
                    continue;
                }
                delete s.waiting[id].marks;
                if (r.departures[i] == uint8(Departure.VoluntaryExit)) _cancelStanding(id);
                if (r.departures[i] != uint8(Departure.HigherBid)) Quality.dropPlace(id);
                if (r.departures[i] != uint8(Departure.PoorService)) continue;
                Quality.Waiting storage w = s.waiting[id];
                Offer memory a;
                a.removals = w.removals;
                Service.acknowledge(a, Departure.PoorService, s.ack, s.spec);
                w.removals = a.removals;
                w.eligibleProgress = a.eligibleProgress;
                w.eligibleTime = a.eligibleTime;
                w.cancelled = true;
                delete w.complete;
                delete w.fingerprint;
                _cancelStanding(id);
            }
        }
        v.acknowledgedDigest = QualityRoster.digest();
    }
}
// forge-lint: disable-end(calls-loop, unsafe-typecast, reentrancy-no-eth)
