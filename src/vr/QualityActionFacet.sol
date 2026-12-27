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

contract QualityActionFacet is VRShared {
    fallback() external {
        Quality.forward(3);
    }

    function requestExit(uint64 id) external {
        Quality.State storage s = Quality.state();
        require(msg.sender == s.custody);
        s.waiting[id].exit = Quality.next();
        s.waiting[id].marks &= 1;
        (bool seated,) = _seatIndex(id);
        if (!seated) {
            _cancelStanding(id);
            IQuality(address(this)).placeOffer(id, 0);
        }
    }

    // Cold state writes include the evidence, queue and both frozen rosters.
    // Charge forwarding through the routed self call separately from the adapter.
    uint256 private constant STATE_BUDGET = 32_000_000;

    function electWithQuality(bytes32 origin, QualityEvidence calldata evidence)
        external
        onlySystem
        locked
        returns (uint8 outcome)
    {
        Quality.State storage s = Quality.state();
        require(s.pending && s.blockNumber == block.number && origin == s.origin);
        require(
            evidence.rows.length <= 16
                && keccak256(msg.data[4:]) == keccak256(abi.encode(origin, evidence))
        );
        Gate memory g = s.gate;
        Service.checkGate(g, origin, evidence, Quality.digest(s.spec));
        Seat[] memory old = QualityRoster.seats();
        Service.classify(old, evidence, s.spec);
        Queue memory q = IQuality(address(this)).qualityQueue();
        require(
            keccak256(abi.encode(s.assignmentId, old, q, IQualityPolicy(s.policy).attemptCursor()))
                == s.frozen
        );
        VRLayout.ModuleCache storage m = VRLayout.load().module;
        uint256 budget = STATE_BUDGET + _inner(m.gasBounds[G_ELECT]) + _inner(m.gasBounds[G_OUTPUT]);
        (bool ok, bool short) =
            _contained(STEP_ELECT, budget, abi.encodeCall(IQuality.stepQuality, (origin, evidence)));
        if (short) revert BudgetShort(STEP_ELECT);
        s.pending = false;
        IQualitySeal(VRC.SEAL_REGISTRY).recordQualityEntry(origin);
        s.attempt = g.nowClock;
        _noteElection(g.nowClock.progress, g.nowClock.ucTime);
        if (!ok) {
            _fault(STEP_ELECT);
            return VRC.ELECT_NO_CANDIDATE;
        }
        return uint8(_tload(RESULT_SLOT));
    }

    function _invoke(bytes32 origin, QualityEvidence calldata e)
        private
        returns (Assessment memory a, bool ready)
    {
        VRLayout.VRStorage storage v = VRLayout.load();
        Clock memory nowClock = Quality.state().gate.nowClock;
        VRCodec.Context memory c = _context(origin, nowClock.progress, nowClock.ucTime);
        c.nTarget = c.nMax;
        bytes memory raw = _callModule(
            v.activeModule,
            v.module.gasBounds[G_ELECT],
            abi.encodeCall(IQualityAdapter.electWithQuality, (VRCodec.encodeContext(c), e)),
            1536,
            false
        );
        bytes memory reply = abi.decode(raw, (bytes));
        bytes memory packed;
        (packed, a) = abi.decode(reply, (bytes, Assessment));
        require(keccak256(raw) == keccak256(abi.encode(abi.encode(packed, a))));
        (uint8 err, uint8 outcome, bool immediate, bytes32 rid) =
            VRCodec.decodeElect(abi.encode(packed));
        require(err == VRCodec.OK && outcome == a.outcome && a.reason <= 4);
        if (outcome == VRC.ELECT_RESERVED) require(rid == a.resultId && a.reason == 0);
        else require(outcome == VRC.ELECT_NO_CANDIDATE && a.reason != 0);
        ready = immediate;
    }

    function _measure(
        Quality.State storage s,
        Seat[] memory old,
        Queue memory q,
        QualityEvidence calldata e,
        uint256 silent
    ) private {
        uint256 total = 0;
        for (uint256 i = 0; i < old.length; ++i) {
            total += old[i].weight;
        }
        if (2 * uint256(e.collectorWeight) <= total) return;
        uint256 j = 0;
        for (uint256 i = 0; i < old.length; ++i) {
            while (q.offers[j].id < old[i].id) ++j;
            Quality.Waiting storage w = s.waiting[old[i].id];
            uint8 prior = Quality.marks(w, old[i].generation);
            w.measuredGeneration = old[i].generation;
            // Any observed participation breaks the streak. Only an
            // incomplete turn sample with no activity preserves it.
            w.marks = silent & (1 << i) != 0 ? 1 : 0;
            if (
                e.rows[i].evmTurns < s.spec.turnMin && e.rows[i].inclusions == 0
                    && e.rows[i].rootSuccesses == 0 && e.rows[i].evmSuccesses == 0
            ) {
                w.marks = prior & 1;
            }
            if (q.offers[j].exitPending) w.marks |= 2;
            // A newly mature action must not stay skipped behind a
            // completed trial from the previous sweep.
            if (w.marks & ~prior != 0) s.moved |= uint16(1 << i);
        }
    }

    function stepQuality(bytes32 origin, QualityEvidence calldata e) external onlySelf {
        Quality.State storage s = Quality.state();
        VRLayout.VRStorage storage v = VRLayout.load();
        IQualityPolicy policy = IQualityPolicy(s.policy);
        uint64 attempt = policy.attemptCursor() + 1;
        Queue memory q = IQuality(address(this)).qualityQueue();
        Seat[] memory old = QualityRoster.seats();
        (Assessment memory a, bool ready) = _invoke(origin, e);
        bytes32 rid = keccak256(
            abi.encode(
                keccak256("unicity.p85.election-result"),
                v.network,
                block.chainid,
                s.policy,
                s.assignmentId,
                attempt,
                origin
            )
        );
        require(
            a.resultId == rid && policy.lastAttemptResult() == rid && a.attempt == attempt
                && policy.attemptCursor() == attempt
        );
        require(
            a.predecessor == s.assignmentId && a.policyDigest == s.gate.policyDigest
                && a.policyId == s.spec.policyId
        );
        require(
            a.evaluatedAt.progress == s.gate.nowClock.progress
                && a.evaluatedAt.ucTime == s.gate.nowClock.ucTime
                && policy.attemptProgress() == a.evaluatedAt.progress
                && policy.attemptTime() == a.evaluatedAt.ucTime
        );
        require(
            a.queueDigest == Quality.queueDigest(q)
                && a.evidenceDigest == keccak256(abi.encode(keccak256("unicity.vr.evidence.v1"), e))
        );
        (Classes memory classes, Mode mode) = Service.classify(old, e, s.spec);
        require(
            a.mode == uint8(mode) && a.departures.length == old.length
                && keccak256(abi.encode(classes)) == keccak256(abi.encode(a.classes))
        );
        require((mode == Mode.Hold) == (a.reason == 1));
        // A recorded refusal counts. A failed hook rolls this back, and
        // recovery keeps the measurement until an actual departure is acked.
        s.moved = 0;
        if (mode != Mode.Hold && a.reason != 4 && e.samples == old.length * s.spec.turns) {
            _measure(s, old, q, e, classes.silent);
        }
        s.latest = abi.encode(a, e, old, q);
        s.evaluatedExclusions = q.excluded;
        ++s.evaluations;
        if (a.outcome == VRC.ELECT_RESERVED) {
            require(
                policy.openResult() == rid && rid != VRC.GENESIS_RESULT
                    && v.outputs[rid].state == VRC.OUT_NONE && v.openOutput == 0
                    && v.pendingPair == 0
            );
            _reserve(rid, v.activeModule, false, attempt);
            bytes memory projection = _callModule(
                v.activeModule,
                v.module.gasBounds[G_OUTPUT],
                abi.encodeCall(IQualityAdapter.reservedMembers, (rid)),
                64 + 16 * 320,
                true
            );
            IQuality(address(this))
                .startQuality(rid, abi.decode(projection, (Member[])), a, e.statHash);
            if (ready) {
                IQuality(address(this)).stepReady(rid);
            } else {
                require(v.standing.registry == address(0));
                _bind(rid, new uint64[](0), false);
            }
        } else {
            require(policy.openResult() == 0);
            for (uint256 i = 0; i < old.length; ++i) {
                require(a.departures[i] == 0);
            }
        }
        _tstore(RESULT_SLOT, a.outcome);
    }

    function qualityPolicy() external view returns (PolicySpec memory policy) {
        return Quality.state().spec;
    }

    function qualityAssignment()
        external
        view
        returns (
            bytes32 assignmentId,
            uint64 rootEpoch,
            uint64 shardEpoch,
            bytes32 assignmentDigest,
            Seat[] memory seats
        )
    {
        Quality.State storage s = Quality.state();
        VRLayout.VRStorage storage v = VRLayout.load();
        return (
            s.assignmentId,
            v.status.knownRootEpoch,
            s.shardEpoch,
            v.acknowledgedDigest,
            QualityRoster.seats()
        );
    }

    function sameAuthority(uint64 id, bytes32 ref) external view returns (bool) {
        VRLayout.VRStorage storage v = VRLayout.load();
        VRLayout.Identity storage identity = v.identities[id];
        require(ref != 0 && ref == identity.stagedRef);
        VRLayout.BindingRecord storage a = v.bindings[identity.currentRef];
        VRLayout.BindingRecord storage b = v.bindings[ref];
        return a.rootNodeWord == b.rootNodeWord && a.rootKeyHash == b.rootKeyHash
            && a.evmNodeWord == b.evmNodeWord && a.evmKeyHash == b.evmKeyHash;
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

    function scheduledBoundary() external view returns (bool) {
        return _hasBoundaryWork();
    }
}
// forge-lint: disable-end(calls-loop, unsafe-typecast, reentrancy-no-eth)
