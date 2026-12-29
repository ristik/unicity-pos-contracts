// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Mode, Classes, Seat, PolicySpec, Departure, InvalidSnapshot} from "./QualityTypes.sol";
import {Service} from "./Service.sol";

/// @notice Exact integer conversion and the joint O -> S -> O authorization.
/// @dev Reuse the scratch arrays across rejected trials. No accepted state aliases them.
library Limits {
    function votingUnits(PolicySpec memory p, uint256 principal) internal pure returns (uint256) {
        return (principal > p.maxVotingStake ? p.maxVotingStake : principal) / p.bondUnit;
    }

    struct Trial {
        uint256 capped;
        uint256 n;
        uint256[16] units;
        uint256[16] raw;
        uint256[16] votes;
        uint256[16] prior;
        uint256[16] bit;
    }

    struct Base {
        uint256 n;
        uint256 total;
        uint256 fault;
        uint256 uncertain;
        uint256 minimum;
        uint256 silent;
        uint256 riskMask;
        uint256 silentMask;
        uint256 lostMask;
        Seat[] old;
        uint256 carryMask;
        uint256 excluded;
        uint256 proven;
        uint256 minSeats;
        uint256 maxSeats;
        Mode mode;
        bool service;
    }

    /// @dev At most three values can exceed a feasible 1/4 ceiling at its
    /// maximum. Remove the largest in turn: each removed term contributes c
    /// to both sides, so (4-k)c <= sum(remaining). No binary search or rounding up.
    function ceiling(uint256[16] memory x, uint256 n)
        private
        pure
        returns (uint256 cap, uint256 total)
    {
        // Caller bounds n to [4,16]. Each value is in [1,2^64), so
        // even the unclipped sum fits 68 bits. Iterate one word at a time.
        uint256 first = 0;
        uint256 second = 0;
        uint256 third = 0;
        assembly ("memory-safe") {
            let end := add(x, shl(5, n))
            for { let cursor := x } lt(cursor, end) { cursor := add(cursor, 32) } {
                let v := mload(cursor)
                if or(iszero(v), shr(64, v)) {
                    total := 0
                    break
                }
                total := add(total, v)
                if gt(v, first) {
                    third := second
                    second := first
                    first := v
                    continue
                }
                if gt(v, second) {
                    third := second
                    second := v
                    continue
                }
                if gt(v, third) { third := v }
            }
        }
        if (total == 0 || total > type(uint64).max) return (0, 0);
        unchecked {
            if (first <= total / 4) return (first, total);
            total -= first;
            if (second <= total / 3) {
                cap = total / 3;
                return (cap, total + cap);
            }
            total -= second;
            if (third <= total / 2) {
                cap = total / 2;
                return (cap, total + cap + cap);
            }
            cap = total - third;
            return (cap, cap * 4);
        }
    }

    function convert(Trial memory t) internal pure returns (uint256 total) {
        uint256 n = t.n;
        if (n < 4 || n > 16) return 0;
        uint256 cap = 0;
        (cap, total) = ceiling(t.units, n);
        if (total == 0) return 0;
        uint256 divisor = total <= 65536 ? 1 : (total - 1) / (65536 - n) + 1;
        uint256[16] memory units = t.units;
        uint256[16] memory raw = t.raw;
        uint256[16] memory votes = t.votes;
        // The three arrays have exactly 16 words. Keep all principal outside
        // these buffers. The divisor is positive, including at the vote limit.
        assembly ("memory-safe") {
            let end := shl(5, n)
            for { let i := 0 } lt(i, end) { i := add(i, 32) } {
                let y := mload(add(units, i))
                if gt(y, cap) { y := cap }
                mstore(add(raw, i), y)
                let z := div(y, divisor)
                mstore(add(votes, i), add(z, iszero(z)))
            }
        }
        if (divisor == 1) return total;
        (cap, total) = ceiling(votes, n);
        for (uint256 i = 0; i < n; ++i) {
            if (votes[i] > cap) votes[i] = cap;
        }
    }

    function load(Seat[] memory roster, PolicySpec memory p, Trial memory t, bool genesis)
        internal
        pure
        returns (uint256 w)
    {
        t.n = roster.length;
        // O and its exact return predate any newly active governance bounds.
        if (t.n < 4 || t.n > 16) revert InvalidSnapshot();
        uint64 last = 0;
        for (uint256 i = 0; i < t.n; ++i) {
            Seat memory a = roster[i];
            uint256 backed = votingUnits(p, a.principal);
            // Only the genesis roster is measured against the minimum and limit here.
            // Later checks do it for every seat that is not simply carried over.
            if (
                a.id <= last || (genesis && a.principal < p.minBond)
                    || a.rawWeight > (genesis ? backed : a.principal / p.bondUnit)
            ) revert InvalidSnapshot();
            if (a.rawWeight < backed || a.principal > p.maxVotingStake) t.capped |= 1 << i;
            t.units[i] = genesis ? backed : a.rawWeight;
            last = a.id;
        }
        w = convert(t);
        if (w == 0) revert InvalidSnapshot();
        for (uint256 i = 0; i < t.n; ++i) {
            if (t.raw[i] != roster[i].rawWeight || t.votes[i] != roster[i].weight) {
                revert InvalidSnapshot();
            }
        }
    }

    function base(Seat[] memory old, PolicySpec memory p, Classes memory c, Mode mode, bool service)
        internal
        pure
        returns (Base memory b)
    {
        b.old = old;
        b.n = old.length;
        b.minSeats = p.minSeats;
        b.maxSeats = p.maxSeats;
        b.mode = mode;
        b.service = service;
        b.riskMask = c.poor | c.unmeasured;
        b.silentMask = c.silent;
        uint256 risk = b.riskMask;
        uint256 silent = b.silentMask;
        uint256 total = 0;
        uint256 uncertain = 0;
        uint256 unavailable = 0;
        uint256 minimum = type(uint256).max;
        // Seats are pointers. The effective weight is the third word.
        assembly ("memory-safe") {
            let end := add(old, shl(5, mload(old)))
            for { let cursor := add(old, 32) } iszero(gt(cursor, end)) { cursor := add(cursor, 32) }
            {
                let votes := mload(add(mload(cursor), 64))
                if lt(votes, minimum) { minimum := votes }
                total := add(total, votes)
                if and(risk, 1) { uncertain := add(uncertain, votes) }
                if and(silent, 1) { unavailable := add(unavailable, votes) }
                risk := shr(1, risk)
                silent := shr(1, silent)
            }
        }
        b.total = total;
        b.uncertain = uncertain;
        b.silent = unavailable;
        b.minimum = minimum;
        b.fault = (total - 1) / 3;
        if (b.silent > b.fault) revert InvalidSnapshot();
    }

    /// Only actual departures can spend the old fault allowance. Several
    /// simultaneous exits can exhaust it, leaving only the empty group.
    function _budget(Base memory b, uint256 removed) private pure returns (uint256 budget) {
        Seat[] memory old = b.old;
        uint256 lost = removed & b.lostMask;
        budget = b.fault;
        // The masks are in O order. A set bit always indexes a member
        // of old, whose third word is its effective weight.
        assembly ("memory-safe") {
            let cursor := add(old, 32)
            for {} lost {
                lost := shr(1, lost)
                cursor := add(cursor, 32)
            } {
                if and(lost, 1) {
                    let votes := mload(add(mload(cursor), 64))
                    if iszero(lt(votes, budget)) {
                        budget := 0
                        break
                    }
                    budget := sub(budget, votes)
                }
            }
        }
    }

    /// True if no group whose old votes fit in the budget has more than limit surviving votes. A member contributes the smaller of
    /// its old and new votes. An entrant has no old votes. K itself is frozen O.
    /// Two members are set aside and the others are dealt into two halves of at most seven. Each half has a list of its groups (old
    /// votes in the high word, surviving votes in the low one), sorted, without groups above the budget and without those that
    /// another group beats at no higher cost. For each choice of the two, one pass over both lists finds the best pair. So the
    /// work has a bound that does not depend on the votes.
    function _groups(Trial memory t, uint256 budget, uint256 limit) private pure returns (bool ok) {
        uint256[16] memory prior = t.prior;
        uint256[16] memory votes = t.votes;
        uint256 n = t.n;
        // The lists are scratch after the free pointer, reused by the next trial: three buffers of 128 groups and the end mark.
        assembly ("memory-safe") {
            // Add a member to the list at src: merge the list with a copy that has the member in every group. The next group is the
            // smaller of x and y, so the first one above the budget ends both. It is written after the tail, which moves only if
            // the group has more surviving votes.
            function join(src, tail, member, cap) {
                let shifted := src
                let y := member
                mstore(tail, 0)
                src := add(src, 32)
                let x := mload(src)
                for {} 1 {} {
                    for {} lt(y, x) {} {
                        if gt(y, cap) {
                            mstore(add(tail, 32), shl(128, 1))
                            leave
                        }
                        let more := gt(and(y, 0xffffffff), and(mload(tail), 0xffffffff))
                        mstore(add(tail, 32), y)
                        tail := add(tail, shl(5, more))
                        shifted := add(shifted, 32)
                        y := add(mload(shifted), member)
                    }
                    if gt(x, cap) {
                        mstore(add(tail, 32), shl(128, 1))
                        leave
                    }
                    let more := gt(and(x, 0xffffffff), and(mload(tail), 0xffffffff))
                    mstore(add(tail, 32), x)
                    tail := add(tail, shl(5, more))
                    src := add(src, 32)
                    x := mload(src)
                }
            }

            // Up the left list while the groups fit with this partner, then down the right one from its last group. In both more
            // votes cost more, so the last one that fits is the best for the partner. Returns the low bits of all best groups.
            function pass(left, right, last, chosen, cap) -> bits {
                let both := 0
                for {} 1 {} {
                    let partner := add(mload(last), chosen)
                    for {} 1 {} {
                        let next := add(mload(left), partner)
                        if gt(next, cap) { break }
                        both := next
                        left := add(left, 32)
                    }
                    bits := or(bits, both)
                    if eq(last, right) { break }
                    last := sub(last, 32)
                }
                bits := and(bits, 0xffffffff)
            }

            let cap := or(shl(32, budget), 0xffffffff)
            let left := mload(0x40)
            let right := add(left, 0x1020)
            let spare := add(right, 0x1020)
            mstore(left, 0)
            mstore(add(left, 32), shl(128, 1))
            mstore(right, 0)
            mstore(add(right, 32), shl(128, 1))
            let first := 0
            let second := 0
            let turn := 0
            for { let i := 0 } lt(i, shl(5, n)) { i := add(i, 32) } {
                let cost := mload(add(prior, i))
                if iszero(cost) { continue }
                let member := mload(add(votes, i))
                if gt(member, cost) { member := cost }
                member := or(shl(32, cost), member)
                if iszero(first) {
                    first := member
                    continue
                }
                if iszero(second) {
                    second := member
                    continue
                }
                // In turn a member for each list. Two calls keep the function apart in the compiled code, with its variables on
                // the stack; inline it costs twice the gas.
                let extended := spare
                turn := iszero(turn)
                switch turn
                case 0 {
                    join(left, extended, member, cap)
                    spare := left
                    left := extended
                }
                default {
                    join(right, extended, member, cap)
                    spare := right
                    right := extended
                }
            }
            let last := right
            for {} iszero(shr(128, mload(add(last, 32)))) {} { last := add(last, 32) }
            // All sums are below 2^17. With this start, bit 31 of a group is set exactly if it has more than limit votes.
            let start := sub(0x7fffffff, limit)
            first := add(first, start)
            let bits := pass(left, right, last, start, cap)
            if lt(bits, 0x80000000) { bits := pass(left, right, last, first, cap) }
            if lt(bits, 0x80000000) {
                bits := pass(left, right, last, add(start, second), cap)
            }
            if lt(bits, 0x80000000) {
                bits := pass(left, right, last, add(first, second), cap)
            }
            ok := lt(bits, 0x80000000)
        }
    }

    function _distance(Base memory b, uint256 n) private pure returns (uint256) {
        if (n < b.minSeats) return b.minSeats - n;
        if (n > b.maxSeats) return n - b.maxSeats;
        return 0;
    }

    function counts(Base memory b, uint256 n, uint256 d, uint256 a) internal pure returns (bool) {
        if (n < 4 || n > 16) return false;
        // Match registry admission. Only S must enter or approach the active range.
        uint256 distance = _distance(b, n);
        if (distance != 0 && distance >= _distance(b, b.n)) return false;
        if (b.mode == Mode.Hold) return d == 0 && a == 0;
        if (b.mode == Mode.EmergencyRepair) return d > 0 && a <= d;
        uint256 r = (n < b.n ? n : b.n) / 4;
        return d <= r && a <= r;
    }

    struct Tally {
        uint256 oldOverlap;
        uint256 newOverlap;
        uint256 distance;
        uint256 risk;
        uint256 silent;
        uint256 min;
        uint256 barred;
    }

    /// @dev Widen before products. The sums fit uint256 because W and W_S <= 65536.
    /// 'removed' uses O's index, including rebindings. A nonzero bit in t is a
    /// surviving authority. The caller identifies actual departures in the
    /// certified poor set, independently of the reason. A change of keys
    /// retains the identity and cannot use the service swap.
    // forge-lint: disable-start(divide-before-multiply)
    function feasible(
        Base memory b,
        Trial memory t,
        uint256 removed,
        uint256 d,
        uint256 a,
        bool poorDeparture
    ) internal pure returns (bool) {
        if (!counts(b, t.n, d, a)) return false;
        if (b.mode == Mode.EmergencyRepair && removed & ~b.silentMask != 0) return false;
        uint256 w = convert(t);
        if (w == 0) return false;
        // F is explicitly floored before the margin comparisons. All tallies
        // are sums over disjoint authorities, and the largest product is 2^32.
        unchecked {
            uint256 f = (w - 1) / 3;
            Tally memory v;
            v.min = w;
            for (uint256 i = 0; i < t.n; ++i) {
                uint256 vote = t.votes[i];
                uint256 bit = t.bit[i];
                if (
                    vote < v.min
                        && (bit != 0 || (t.capped & (1 << i) == 0 && t.raw[i] == t.units[i]))
                ) v.min = vote;
                if (b.excluded & bit != 0) {
                    if (vote > t.prior[i]) return false;
                    if (b.riskMask & bit == 0) v.barred += vote;
                }
                if (bit == 0 || b.riskMask & bit != 0) v.risk += vote;
                uint256 prior = t.prior[i];
                if (bit == 0) continue;
                if (b.carryMask & bit != 0 && vote > prior) return false;
                if (b.mode == Mode.Hold && vote != prior) return false;

                if (b.silentMask & bit != 0) v.silent += vote;
                v.oldOverlap += prior;
                v.newOverlap += vote;
                uint256 x = prior * w;
                uint256 y = vote * b.total;
                v.distance += x > y ? x - y : y - x;
            }
            if (a != 0 && v.risk + v.barred > f) return false;
            // With exact K=O the two overlaps exchange places, T is symmetric,
            // and a shrinking return has floor(F_O*b_i^O/b_i^O) = F_O.
            if (3 * v.oldOverlap <= 2 * b.total || 3 * v.newOverlap <= 2 * w) return false;
            v.distance += (b.total - v.oldOverlap) * w + (w - v.newOverlap) * b.total;
            uint256 product = w * b.total;
            if (b.mode == Mode.Hold) return v.distance == 0;
            if (b.mode == Mode.EmergencyRepair) {
                uint256 residual = w * (b.fault - b.silent);
                if (
                    3 * v.distance >= 2 * product || b.total * f <= b.total * v.silent + residual
                        || b.total * f < b.total * v.risk + residual
                ) return false;
            } else {
                if (2 * v.distance > product) return false;
                if (
                    b.service && (d != 0 || a != 0 || v.distance != 0) && v.risk > v.min
                        && v.risk + v.min > f
                ) {
                    if (!(d == 1 && a == 1 && poorDeparture
                                && (removed & b.proven != 0
                                    || (b.uncertain > b.minimum
                                        && b.uncertain + b.minimum > b.fault)) && v.risk <= f
                                && b.total * f + w * b.uncertain >= b.total * v.risk + w * b.fault))
                    {
                        return false;
                    }
                }
            }
            return groups(b, t, removed, f);
        }
    }

    // forge-lint: disable-end(divide-before-multiply)

    function groups(Base memory b, Trial memory t, uint256 removed, uint256 f)
        internal
        pure
        returns (bool)
    {
        // A group cannot gain weight from a member's own top-up.
        if (f >= b.fault) return true;
        uint256 budget = _budget(b, removed);
        return budget <= f || _groups(t, budget, f);
    }

    function same(Seat memory x, Seat memory y) internal pure returns (bool equal) {
        // Compare the identity and the four consecutive authority words.
        assembly ("memory-safe") {
            equal := and(
                eq(mload(x), mload(y)),
                eq(keccak256(add(x, 128), 128), keccak256(add(y, 128), 128))
            )
        }
    }

    /// @notice Recheck the proposed PoS seats including exact return and authority changes.
    /// Scheduled removals and mandatory bars must already have been resolved
    /// into their certified reasons. Service selection derives those from Queue.
    function check(
        PolicySpec memory p,
        Seat[] memory old,
        Seat[] memory next,
        Seat[] memory recovery,
        Classes memory c,
        Mode mode,
        uint8[] memory why,
        bool service
    ) internal pure returns (bool) {
        return checkProven(p, old, next, recovery, c, mode, why, service, 0, 0);
    }

    function checkProven(
        PolicySpec memory p,
        Seat[] memory old,
        Seat[] memory next,
        Seat[] memory recovery,
        Classes memory c,
        Mode mode,
        uint8[] memory why,
        bool service,
        uint16 proven,
        uint16 excluded
    ) internal pure returns (bool) {
        Service.validate(p);
        if (
            keccak256(abi.encode(old)) != keccak256(abi.encode(recovery))
                || why.length != old.length
        ) return false;
        // Native PoS repair has no service evidence, entrants or voluntary departures.
        if (!service && (mode != Mode.Routine || (c.healthy | c.poor | c.unmeasured) != 0)) {
            return false;
        }
        if (
            (c.healthy | c.poor | c.unmeasured) >> old.length != 0
                || c.poor != (c.poorVotes | c.poorRoot | c.poorEvm) || c.silent & ~c.poor != 0
                || c.poor & c.unmeasured != 0 || c.healthy & (c.poor | c.unmeasured) != 0
        ) return false;
        Trial memory t;
        load(old, p, t, false);
        t.capped = 0;
        load(next, p, t, false);
        Base memory b = base(old, p, c, mode, service);
        b.proven = proven & excluded;
        b.excluded = excluded;
        b.lostMask = b.proven;

        uint256 mask = 0;
        uint256 d = 0;
        uint256 servicePoor = 0;
        uint256[16] memory priorRaw;
        bool poorDeparture = false;
        uint256 j = 0;
        for (uint256 i = 0; i < old.length; ++i) {
            while (j < next.length && next[j].id < old[i].id) ++j;
            bool present = j < next.length && next[j].id == old[i].id;
            if (present && same(old[i], next[j])) {
                if (why[i] != 0) return false;
                // Only proof permits a discretionary reduction of an
                // installed seat. Restore other inputs before recomputing
                // the quarter cap so incidental clipping is still allowed.
                if (next[j].rawWeight < old[i].rawWeight && proven & excluded & (1 << i) == 0) {
                    uint256 backed = votingUnits(p, next[j].principal);
                    // Still above the limit, it was only clipped by the quarter cap.
                    if (next[j].rawWeight > backed) backed = next[j].principal / p.bondUnit;
                    t.units[j] = old[i].rawWeight < backed ? old[i].rawWeight : backed;
                }
                t.bit[j] = 1 << i;
                priorRaw[j] = old[i].rawWeight;
                t.prior[j] = old[i].weight;
                continue;
            }
            if (
                why[i] == 0 || why[i] > 7
                    || present != (why[i] == uint8(Departure.AuthorizedRebinding))
            ) {
                return false;
            }
            if (!service && why[i] > uint8(Departure.GovernanceRemoval)) return false;
            if (present) {
                t.prior[j] = old[i].weight;
            }
            // The higher-priority evidence reason cannot erase certified poor
            // service. The same sole-swap margin and uncertainty tests apply.
            if ((excluded & (1 << i) != 0) != (why[i] == uint8(Departure.EvidenceExclusion))) {
                return false;
            }
            if (why[i] == uint8(Departure.PoorService)) {
                if (!service || c.poor & (1 << i) == 0) return false;
                if (c.silent & (1 << i) == 0 && ++servicePoor > p.otherPoorMax) return false;
            }
            if (why[i] == uint8(Departure.HigherBid) && c.healthy & (1 << i) == 0) return false;
            if (mode == Mode.EmergencyRepair && why[i] > uint8(Departure.PoorService)) {
                return false;
            }
            // The selector authenticates the wait. The certified reason
            // is the only evidence of it available to the roster check.
            if (!present && (why[i] == uint8(Departure.VoluntaryExit) || c.silent & (1 << i) != 0))
            {
                b.lostMask |= 1 << i;
            }
            if (!present && c.poor & (1 << i) != 0) poorDeparture = true;
            mask |= 1 << i;
            ++d;
        }
        uint256 a = next.length + d - old.length;
        if (!service && a != 0) return false;
        if (!feasible(b, t, mask, d, a, poorDeparture)) return false;
        for (uint256 i = 0; i < next.length; ++i) {
            Seat memory seat = next[i];
            if (t.raw[i] != seat.rawWeight) return false;
            // Below the minimum or above the limit only a carried seat may stay,
            // and only without gaining raw weight or votes.
            if (
                (seat.principal < p.minBond || seat.rawWeight > votingUnits(p, seat.principal))
                    && (t.bit[i] == 0 || seat.rawWeight > priorRaw[i] || t.votes[i] > t.prior[i])
            ) return false;
        }
        return true;
    }
}
