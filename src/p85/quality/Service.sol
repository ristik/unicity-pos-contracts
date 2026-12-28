// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {
    Clock,
    Position,
    Interval,
    Rate,
    PolicySpec,
    Gate,
    QualityEvidence,
    QualityRow,
    Seat,
    Offer,
    Classes,
    Mode,
    Departure,
    InvalidPolicy,
    InvalidEvidence
} from "./QualityTypes.sol";

/// @notice Pure policy checks on the host's authenticated, post-import snapshot.
library Service {
    /// @dev The rule on groups (Limits.groups) costs about 8,100 gas for each of these votes, in each of up to 33 trials of an
    /// election with 16 seats. Twenty votes keep the most expensive election found below two thirds of the gas of the election call.
    uint256 internal constant MAX_SEAT_VOTES = 20;

    function _gcd(uint256 a, uint256 b) private pure returns (uint256) {
        while (b != 0) (a, b) = (b, a % b);
        return a;
    }

    function _rate(Rate memory r, uint256 num, uint256 den) private pure returns (bool) {
        return r.num == num && r.den == den;
    }

    /// @notice The relations of the minimum bond and the voting limit, at genesis and for every change: whole votes, at least ten
    /// behind the minimum, and at most MAX_SEAT_VOTES for one member. They do not depend on the committee size in force.
    function stakeValues(uint256 minimum, uint256 limit, uint256 unit)
        internal
        pure
        returns (bool)
    {
        return unit != 0 && minimum % unit == 0 && limit % unit == 0 && minimum >= 10 * unit
            && limit >= minimum && limit <= MAX_SEAT_VOTES * unit;
    }

    /// @dev The root judges service with the same thresholds, so a policy can't change them alone.
    function validate(PolicySpec memory p) internal pure returns (bool fine) {
        // The legacy, unpaged prototype has no ceiling. Above four units the
        // selector uses three entry levels, so every action fits 32 trials.
        if (p.maxVotingStake != type(uint128).max && p.maxVotingStake > 4 * uint256(p.bondUnit)) {
            if (!stakeValues(p.minBond, p.maxVotingStake, p.bondUnit)) revert InvalidPolicy();
            fine = true;
        }
        uint256 l = p.profile == 1 ? 8 : 64;
        if (
            (p.profile != 1 && p.profile != 2) || p.turns != l || p.collectorMin != l / 2
                || p.horizonFactor != 2 || p.gapFactor != 4 || p.gapOffset != 4
                || p.turnMin != l / 2 || p.minSeats < 4 || p.maxSeats > 16
                || p.minSeats > p.maxSeats || p.maxOffers != 20 || p.maxLots != 1 || p.bondUnit == 0
                || p.minBond == 0 || p.maxVotingStake < p.minBond || p.maxVotingStake < p.bondUnit
                || p.maxVotes != 65536 || !_rate(p.shareCap, 1, 4) || !_rate(p.turnover, 1, 4)
                || !_rate(p.routineDistance, 1, 2) || !_rate(p.repairDistance, 2, 3)
                || !_rate(p.poorRate, 1, 2) || !_rate(p.healthyRate, 7, 8) || p.otherPoorMax != 1
                || p.firstExclusion != 2 || p.maxExclusion != 8 || p.newcomerDeferral != 1
                || p.regular.rounds == 0 || 2 * uint256(p.regular.rounds) > p.regular.ucSeconds
                || p.regular.rounds != p.emergencyMin.rounds
                || p.regular.ucSeconds != p.emergencyMin.ucSeconds
        ) revert InvalidPolicy();
    }

    function thresholds(Clock memory ack, Clock memory attempt, Interval memory period)
        internal
        pure
        returns (uint256, uint256)
    {
        return (
            uint256(ack.progress > attempt.progress ? ack.progress : attempt.progress)
                + period.rounds,
            uint256(ack.ucTime > attempt.ucTime ? ack.ucTime : attempt.ucTime) + period.ucSeconds
        );
    }

    /// @dev The caller supplies the certified execution position. A renewed
    /// application after a cancellation must not inherit the previous priority.
    function completedAt(Offer memory prior, Offer memory current, Position memory txPosition)
        internal
        pure
        returns (Position memory)
    {
        if (!current.eligible) return Position(0, 0);
        if (
            !prior.eligible || prior.id != current.id || prior.generation != current.generation
                || prior.bindingRef != current.bindingRef
                || prior.consentDigest != current.consentDigest
                || prior.principal != current.principal || prior.lotsDigest != current.lotsDigest
        ) {
            return txPosition;
        }
        return prior.completeAt;
    }

    /// @dev Apply after a completed evaluation (including Hold) or a certified
    /// readiness timeout. Skipped gates do not consume the one-evaluation deferral.
    function deferral(bool pending, bool completed, bool readinessTimeout, bool newcomer)
        internal
        pure
        returns (bool)
    {
        return (readinessTimeout && newcomer) || (pending && !completed);
    }

    /// @dev Called once on an ordinary Ack. A cancelled offer must be submitted afresh.
    function acknowledge(Offer memory a, Departure why, Clock memory ack, PolicySpec memory p)
        internal
        pure
    {
        if (why != Departure.PoorService) return;
        uint256 i = a.removals++;
        uint256 factor = i >= 2 ? p.maxExclusion : uint256(p.firstExclusion) << i;
        a.eligibleProgress = ack.progress + factor * p.regular.rounds;
        a.eligibleTime = ack.ucTime + factor * p.regular.ucSeconds;
        a.eligible = false;
        a.consentDigest = 0;
        a.completeAt.blockNumber = 0;
        a.completeAt.counter = 0;
    }

    function eligible(Offer memory a, Clock memory nowClock, PolicySpec memory p)
        internal
        pure
        returns (bool)
    {
        return a.eligible && !a.deferNext && !a.exitPending && a.principal >= p.minBond
            && a.principal >= p.bondUnit && nowClock.progress >= a.eligibleProgress
            && nowClock.ucTime >= a.eligibleTime;
    }

    function checkGate(
        Gate memory g,
        bytes32 origin,
        QualityEvidence memory e,
        bytes32 policyDigest
    ) internal pure {
        if (
            !g.required || g.path != 2 || g.health != 0 || g.policyDigest != policyDigest
                || e.origin != origin || e.trHash != g.trHash
                || e.authorizedRound != g.authorizedRound || e.rootEpoch != g.rootEpoch
                || e.shardEpoch != g.shardEpoch || e.assignmentDigest != g.acknowledgedDigest
                || e.profile != g.profile || e.n != g.n
        ) revert InvalidEvidence();
    }

    /// @dev validate pins the policy to these rates.
    function _duty(uint256 turns, uint256 successes, PolicySpec memory p)
        private
        pure
        returns (bool good, bool poor)
    {
        good = turns >= p.turnMin && 8 * successes >= 7 * turns;
        poor = turns - successes >= p.turnMin && 2 * successes <= turns;
    }

    function _check(QualityRow memory r, uint256 m, uint256 w, uint256 l, bool majority)
        private
        pure
    {
        uint256 bound = m == 0 ? 1 : m;
        if (
            r.inclusions > m || r.lowerDen == 0 || r.upperDen == 0 || r.lowerDen > bound
                || r.upperDen > bound || r.upperNum > r.upperDen
                || uint256(r.lowerNum) * r.upperDen > uint256(r.upperNum) * r.lowerDen
                || _gcd(r.lowerNum, r.lowerDen) != 1 || _gcd(r.upperNum, r.upperDen) != 1
                || (!majority && (r.lowerNum != 0 || r.upperNum != 1 || r.upperDen != 1))
                || r.rootSuccesses > r.rootTurns || r.rootTurns > l || r.evmSuccesses > r.evmTurns
                || r.evmTurns > l || r.nextCollectorWeight > w
                || ((r.nextCollectorWeight == 0) != (r.rootTurns == r.rootSuccesses))
        ) revert InvalidEvidence();
    }

    /// @dev The caller first validates the installed conversion and policy.
    function classify(Seat[] memory old, QualityEvidence memory e, PolicySpec memory p)
        internal
        pure
        returns (Classes memory c, Mode mode)
    {
        uint256 n = old.length;
        uint256 m = e.samples;
        if (
            n < 4 || n > 16 || n != e.n || n != e.rows.length || e.profile != p.profile
                || m > n * p.turns || (m < p.collectorMin && e.collectorWeight != 0)
                || uint256(e.counted) >> n != 0
        ) revert InvalidEvidence();
        uint256 w = 0;
        uint256 mu = type(uint64).max;
        for (uint256 i = 0; i < n; ++i) {
            w += old[i].weight;
            if (old[i].weight < mu) mu = old[i].weight;
        }
        if (e.collectorWeight > w || w == 0 || (e.observationRound == 0 && m != 0)) {
            revert InvalidEvidence();
        }
        uint256 f = (w - 1) / 3;
        bool full = m == n * p.turns;
        bool majority = 2 * uint256(e.collectorWeight) > w;
        uint256 included = 0;
        uint256 healthy = 0;
        uint256 silent = 0;
        uint256 counted = 0;
        for (uint256 i = 0; i < n; ++i) {
            QualityRow memory r = e.rows[i];
            _check(r, m, w, p.turns, majority);
            if (e.observationRound == 0 && (r.rootTurns != 0 || r.evmTurns != 0)) {
                revert InvalidEvidence();
            }
            uint256 v = old[i].weight;
            included += v * r.inclusions;
            // n <= 16.
            // forge-lint: disable-next-line(unsafe-typecast)
            uint16 bit = uint16(1 << i);
            (bool rootH, bool rootP) = _duty(r.rootTurns, r.rootSuccesses, p);
            (bool evmH, bool evmP) = _duty(r.evmTurns, r.evmSuccesses, p);
            if (full && 2 * uint256(r.upperNum) <= r.upperDen) {
                c.poorVotes |= bit;
            }
            if (rootP && r.nextCollectorWeight > f) c.poorRoot |= bit;
            if (evmP) c.poorEvm |= bit;
            bool serves = full && evmH && c.poorRoot & bit == 0
                && 8 * uint256(r.lowerNum) >= 7 * uint256(r.lowerDen);
            if (e.counted & bit != 0) {
                if (!serves) revert InvalidEvidence();
                counted += v;
            }
            if ((c.poorVotes | c.poorRoot | c.poorEvm) & bit != 0) {
                c.poor |= bit;
                if (
                    full && majority && r.inclusions == 0 && r.rootSuccesses == 0
                        && r.evmSuccesses == 0 && r.evmTurns >= p.turnMin
                ) {
                    c.silent |= bit;
                    silent += v;
                }
            } else if (!full || !majority || r.evmTurns < p.turnMin) {
                c.unmeasured |= bit;
            } else if (rootH && serves) {
                c.healthy |= bit;
                healthy += v;
            }
        }
        if (included < m * (w - f) || silent > f) revert InvalidEvidence();
        bool pause = 2 * healthy <= w;
        if (e.counted != 0) {
            // One small group of collectors explains the missed root turns. Only the root can tell
            // from its history which one. It names the members that serve well before all others.
            if (!pause || 2 * counted <= w) revert InvalidEvidence();
            pause = false;
        }
        mode = pause ? Mode.Hold : f - silent < mu ? Mode.EmergencyRepair : Mode.Routine;
    }
}
