// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {
    Clock,
    PolicySpec,
    Gate,
    QualityEvidence,
    Seat,
    Offer,
    Position,
    Queue,
    ChangeRef,
    Classes,
    Mode,
    Departure,
    Decision,
    Reason,
    Pick,
    InvalidSnapshot
} from "./QualityTypes.sol";
import {Service} from "./Service.sol";
import {Limits} from "./Limits.sol";

/// @notice One service evaluation. The authenticated gate and queue are inputs,
/// never reread during selection. Every candidate is measured against O.
library QualitySelection {
    struct State {
        Queue q;
        Seat[] old;
        Limits.Base base;
        Limits.Trial trial;
        Decision result;
        uint256[20] units;
        uint256[20] oldBit;
        uint256[20] oldVote;
        uint256[16] index;
        uint256[20] rank;
        uint256 applicants;
        uint256 capped;
        uint256[20] maximum;
        bool poorDeparture;
        bool resized;
        bool bounded;
        // The internal test harness can compare against a single uncached pass.
        bool uncached;
        bool unpaged;
        bool fine;
        uint256 floor; // lowest award of an entrant
        uint256 grid; // distance between its awards
        uint256 limit; // most votes of a seat
        uint256 over; // O bits above the voting limit
        uint256 members; // offer bits
        uint256 departed; // O bits
        uint256 governance;
        uint256 waited;
        uint256 exits;
        uint256 departures;
        uint256 arrivals;
        uint256 trials;
        bool requested;
        uint256 changed;
        uint256 rebound;
        uint256 paused;
        uint256 failed;
        uint128 done;
        uint128 current;
        bool stopped;
    }

    function _pos(Position memory a) private pure returns (uint256) {
        return (uint256(a.blockNumber) << 64) | a.counter;
    }

    function _better(Offer memory a, Offer memory b) private pure returns (bool) {
        if (a.principal != b.principal) return a.principal > b.principal;
        uint256 ap = _pos(a.completeAt);
        uint256 bp = _pos(b.completeAt);
        if (ap != bp) return ap < bp;
        return a.id < b.id;
    }

    function _oldIndex(Seat[] memory old, uint64 id) private pure returns (uint256 i) {
        while (i < old.length && old[i].id != id) ++i;
    }

    function _prepare(State memory s, PolicySpec memory p, Clock memory nowClock) private pure {
        Queue memory q = s.q;
        if (
            q.offers.length > p.maxOffers || q.removals.length > 4
                || (q.excluded | q.underbonded) >> s.old.length != 0
        ) revert InvalidSnapshot();
        uint256 k = 0;
        for (uint256 j = 0; j < q.offers.length; ++j) {
            Offer memory o = q.offers[j];
            if (o.id == 0 || (j != 0 && o.id <= q.offers[j - 1].id)) revert InvalidSnapshot();
            s.units[j] = Limits.votingUnits(p, o.principal);
            s.maximum[j] = s.units[j];
            if (o.principal > p.maxVotingStake) s.capped |= 1 << j;
            if (k < s.old.length && o.id == s.old[k].id) {
                Seat memory prior = s.old[k];
                // The four key words and payee are consecutive static
                // fields of Seat, in the order of the binding preimage.
                bytes32 binding;
                assembly ("memory-safe") { binding := keccak256(add(prior, 128), 160) }
                if (
                    o.generation != prior.generation
                        || (s.changed & (1 << k) == 0 && o.bindingRef != binding)
                ) {
                    revert InvalidSnapshot();
                }
                uint256 bit = 1 << k;
                s.index[k] = j;
                s.oldBit[j] = bit;
                s.oldVote[j] = prior.weight;
                // The installed weight stays while its stake covers it. A
                // reduction to the limit is tried on its own.
                if (o.principal / p.bondUnit >= prior.rawWeight) {
                    s.units[j] = prior.rawWeight;
                    if (prior.rawWeight > s.maximum[j]) s.over |= bit;
                }
                s.members |= 1 << j;
                if (o.exitPending) s.exits |= bit;
                // A withdrawn offer can only carry the installed authority.
                if (!o.eligible) s.paused |= bit;
                ++k;
            } else if (Service.eligible(o, nowClock, p)) {
                uint256 i = s.applicants++;
                while (i > 0 && _better(o, q.offers[s.rank[i - 1]])) {
                    s.rank[i] = s.rank[i - 1];
                    --i;
                }
                s.rank[i] = j;
            }
            // Entrants and rebindings. Rank by principal, keeping the cap
            // bit for any whole units left outstanding (Limits.load).
            if (s.oldBit[j] & ~s.rebound == 0 && s.maximum[j] > s.floor) {
                // Round down to one of the three entry levels.
                uint256 rest = (s.maximum[j] - s.floor) % s.grid;
                if (rest != 0) s.capped |= 1 << j;
                s.maximum[j] -= rest;
            }
        }
        if (k != s.old.length) revert InvalidSnapshot();
        for (uint256 i = 0; i < q.removals.length; ++i) {
            ChangeRef memory r = q.removals[i];
            if (
                r.changeId == 0 || r.id == 0 || r.scheduledAt > nowClock.progress
                    || r.scheduledTime > nowClock.ucTime
            ) revert InvalidSnapshot();
            if (i != 0) {
                ChangeRef memory prev = q.removals[i - 1];
                if (
                    r.scheduledAt < prev.scheduledAt
                        || (r.scheduledAt == prev.scheduledAt && r.changeId <= prev.changeId)
                ) revert InvalidSnapshot();
            }
            for (uint256 j = 0; j < i; ++j) {
                if (q.removals[j].changeId == r.changeId) revert InvalidSnapshot();
            }
            uint256 idx = _oldIndex(s.old, r.id);
            if (idx < k) s.governance |= 1 << idx;
        }
    }

    function _reason(State memory s, uint256 bit, Departure why) private pure returns (Departure) {
        if (s.q.excluded & bit != 0) return Departure.EvidenceExclusion;
        if (s.q.underbonded & bit != 0) return Departure.BondIneligible;
        if (s.governance & bit != 0) return Departure.GovernanceRemoval;
        return why;
    }

    // One bit per action, independent of price. At 4x, even a departure
    // trying every profile takes <= 2*(4+4+3+2+1+1) trials including cuts
    // and removal alone. The fine policy has three entry levels, each
    // capped or uncapped: <= 2*(2*(3+2+1)+1) = 26 including removal.
    // 0..47 departures, 48..63 rebindings, 64..79 resizes,
    // 80..93 growth (at most four arrivals), 94 lowering to the limit, 95 common raise,
    // 96..111 displacements (20 offers minus >=4 incumbents).
    // Repair has exactly one action per silent seat, regardless of reason.
    uint128 internal constant REPAIR = uint128(type(uint16).max) << 112;
    uint128 internal constant ROUTINE_SEAT = 0x00010001000100010001;

    // Five groups are seat-indexed. Growth and bid rank are independent.
    function remaining(uint128 done, uint16 moved, uint16 newlyExcluded)
        internal
        pure
        returns (uint128)
    {
        uint128 affected = moved | newlyExcluded;
        return done & ~(affected * ROUTINE_SEAT | (affected << 112));
    }

    // The policy packs the two sweeps, the last silence mask and a
    // once-per-sweep silence retry per seat and mode beside attemptCursor.
    // Repeatedly resuming and stopping service cannot reset an entire page.
    // forge-lint: disable-start(unsafe-typecast)
    function reopen(uint176 work, uint16 moved, uint16 excluded, uint16 silent)
        internal
        pure
        returns (uint128 done, uint16 routine, uint16 repair)
    {
        done = remaining(uint128(work), moved, excluded);
        uint16 fresh = silent & ~uint16(work >> 128);
        routine = uint16(work >> 144) & ~moved;
        repair = uint16(work >> 160) & ~moved;
        // Only spend a retry when there is a completed action to reopen.
        uint128 seats = done | (done >> 16) | (done >> 32) | (done >> 48) | (done >> 64);
        uint16 r = fresh & ~routine & uint16(seats);
        uint16 e = fresh & ~repair & uint16(done >> 112);
        done &= ~(uint128(r) * ROUTINE_SEAT | (uint128(e) << 112));
        routine |= r;
        repair |= e;
    }
    // forge-lint: disable-end(unsafe-typecast)

    function progress(uint128 done, uint16 silent, uint16 routine, uint16 repair, Mode mode)
        internal
        pure
        returns (uint176 work)
    {
        // An inactive sweep may have had every mark reopened. It has not
        // completed, so do not restore its retry allowances yet.
        if (mode == Mode.Routine && done & ~REPAIR == 0) routine = 0;
        if (mode == Mode.EmergencyRepair && done & REPAIR == 0) repair = 0;
        if (done == 0 && routine == 0 && repair == 0) return 0;
        work = uint176(done) | (uint176(silent) << 128) | (uint176(routine) << 144)
            | (uint176(repair) << 160);
    }

    function _enter(State memory s, uint256 slot) private pure returns (bool) {
        // Action slots end at 127.
        // forge-lint: disable-next-line(unsafe-typecast)
        s.current = uint128(1 << slot);
        if (s.stopped || s.done & s.current != 0) return false;
        s.done |= s.current;
        return true;
    }

    function _test(State memory s, uint256 members, uint256 departed, uint256 d, uint256 a)
        private
        pure
        returns (bool)
    {
        if (s.bounded && !s.unpaged && s.trials == 32) {
            s.stopped = true;
            s.result.resume = s.done & ~s.current;
            return false;
        }
        ++s.trials;
        // A failed size trial still consumes a slot, but must never write
        // beyond the sixteen-seat tally.
        Limits.Trial memory t = s.trial;
        t.capped = 0;
        uint256 n = 0;
        for (uint256 j = 0; members != 0; ++j) {
            if (members & 1 != 0) {
                if (n == 16) return false;
                t.units[n] = s.units[j];
                if (s.capped & (1 << j) != 0 || s.units[j] < s.maximum[j]) t.capped |= 1 << n;
                t.bit[n] = s.oldBit[j];
                t.prior[n] = s.oldVote[j];
                ++n;
            }
            members >>= 1;
        }
        t.n = n;
        return Limits.feasible(s.base, t, departed, d, a, s.poorDeparture);
    }

    /// Start with the largest award. A failed trial must leave the entire
    /// previous allocation intact. Only proven double signers may be cut.
    function _fit(
        State memory s,
        uint256 members,
        uint256 departed,
        uint256 d,
        uint256 a,
        uint256 j
    ) private pure returns (bool) {
        if (!Limits.counts(s.base, s.old.length - d + a, d, a)) {
            return _test(s, members, departed, d, a);
        }
        uint256 old = s.units[j];
        uint256 award = s.maximum[j];
        bool adding = a > s.arrivals;
        if (!adding) award = old;
        while (true) {
            s.units[j] = award;
            if (_test(s, members, departed, d, a)) return true;
            if (!s.stopped && s.base.proven & ~departed != 0) {
                uint256[20] memory saved;
                bool cut = false;
                for (uint256 i = 0; i < s.old.length; ++i) {
                    if (s.base.proven & ~departed & (1 << i) == 0) continue;
                    uint256 k = s.index[i];
                    if (s.units[k] <= 1) continue;
                    saved[k] = s.units[k];
                    s.units[k] = 1;
                    cut = true;
                }
                if (cut && _test(s, members, departed, d, a)) return true;
                for (uint256 k = 0; k < 20; ++k) {
                    if (saved[k] != 0) s.units[k] = saved[k];
                }
            }
            // Only the fixed-cap policy enumerates units. The legacy
            // unbounded profile can have 128-bit principal amounts.
            if (!adding || award <= s.floor || !s.bounded || s.stopped) break;
            award -= s.grid;
        }
        s.units[j] = old;
        return false;
    }

    /// @dev The sentinel old.length means growth, offers.length means removal alone.
    function _attempt(State memory s, uint256 i, uint256 j, Departure why)
        private
        pure
        returns (bool)
    {
        bool remove = i < s.old.length;
        bool add = j < s.q.offers.length;
        uint256 members = s.members;
        uint256 departed = s.departed;
        uint256 d = s.departures;
        uint256 a = s.arrivals;
        if (remove) {
            members &= ~(1 << s.index[i]);
            departed |= 1 << i;
            ++d;
        }
        if (add) {
            members |= 1 << j;
            ++a;
        }
        // Preserve the accepted prefix when the next trial fails.
        bool prior = s.poorDeparture;
        if (remove && s.result.classes.poor & (1 << i) != 0) s.poorDeparture = true;
        if (!_fit(s, members, departed, d, a, add ? j : 0)) {
            s.poorDeparture = prior;
            return false;
        }
        s.failed = 0;
        s.members = members;
        s.departed = departed;
        s.departures = d;
        s.arrivals = a;
        if (remove) s.result.departures[i] = uint8(why);
        return true;
    }

    /// Queue order decides who wins. Once an unused bid fails every
    /// award, other bids with identical units and cap status give exactly
    /// the same tallies for this departure. A successful trial resets this
    /// cache before considering the next departure or vacancy.
    function _withBid(State memory s, uint256 i, Departure why) private pure returns (bool) {
        uint256 previous = 0;
        for (uint256 k = 0; k < s.applicants && !s.stopped; ++k) {
            uint256 j = s.rank[k];
            if (s.members & (1 << j) != 0) continue;
            uint256 profile = (s.maximum[j] << 1) | ((s.capped >> j) & 1);
            if (profile == previous) continue;
            previous = profile;
            s.requested = true;
            if (_attempt(s, i, j, why)) return true;
        }
        return false;
    }

    function _depart(State memory s, uint256 i, Departure why) private pure returns (bool) {
        if (i == s.old.length || s.departed & (1 << i) != 0) return false;
        s.requested = true;
        why = _reason(s, 1 << i, why);
        uint256 group = why == Departure.GovernanceRemoval
            ? 16
            : why == Departure.EvidenceExclusion || why == Departure.BondIneligible ? 0 : 32;
        if (s.result.mode == Mode.EmergencyRepair) group = 112;
        if (!_enter(s, group + i)) return false;
        // Interchangeable outgoing seats have the same limits until the
        // next acceptance. Include every per-seat input to the tally.
        Limits.Base memory b = s.base;
        uint256 bit = 1 << i;
        // Poor service and proof are independent inputs to the swap test.
        // The loss bit alone can also represent a silent member.
        uint256 flags =
            ((b.riskMask & bit)
                    | ((b.silentMask & bit) << 1)
                    | ((b.lostMask & bit) << 2)
                    | ((b.carryMask & bit) << 3)
                    | ((b.proven & bit) << 4)
                    | ((s.result.classes.poor & bit) << 5)) >> i;
        // The installed raw weight bounds units to 64 bits. Pack the
        // reason above both weights and the single-bit predicates.
        uint256 key = (uint256(why) << 136) | (s.units[s.index[i]] << 72)
            | (uint256(s.old[i].weight) << 8) | flags;
        if (!s.uncached && s.failed == key) return false;
        if (_withBid(s, i, why) || (!s.stopped && _attempt(s, i, s.q.offers.length, why))) {
            return true;
        }
        s.failed = key;
        return false;
    }

    function _ordered(State memory s, uint256 todo, Departure why) private pure {
        while (todo != 0 && !s.stopped) {
            uint256 best = s.old.length;
            uint256 priority = 0;
            for (uint256 i = 0; i < s.old.length; ++i) {
                if (todo & (1 << i) == 0) continue;
                Offer memory o = s.q.offers[s.index[i]];
                uint256 score = why == Departure.VoluntaryExit
                    ? type(uint256).max - _pos(o.exitAt)
                    : why == Departure.BondIneligible
                        ? type(uint256).max - o.principal
                        : s.old[i].weight;
                if (score > priority) {
                    best = i;
                    priority = score;
                }
            }
            _depart(s, best, why);
            todo &= ~(1 << best);
        }
    }

    function _routine(State memory s) private pure {
        Classes memory c = s.result.classes;
        uint256 poor = c.poor & ~c.silent & ~s.waited & ~s.departed & ~s.q.excluded;
        uint256 two =
            (c.poorRoot & c.poorVotes) | (c.poorRoot & c.poorEvm) | (c.poorVotes & c.poorEvm);
        uint256 three = c.poorRoot & c.poorEvm & c.poorVotes;
        // Within each duty count, missing votes take priority. Within
        // each group the installed order is increasing identity.
        for (uint256 level = 5; level > 0 && poor != 0; --level) {
            uint256 group = poor & (level == 5 ? three : level >= 3 ? two : poor);
            if (level & 1 == 0) group &= c.poorVotes;
            poor &= ~group;
            for (uint256 i = 0; group != 0; ++i) {
                if (group & 1 != 0 && _depart(s, i, Departure.PoorService)) {
                    poor = 0;
                    break;
                }
                group >>= 1;
            }
        }
        uint256 leaving = (~c.poor | s.waited) & ~s.departed & ~s.q.excluded;
        _ordered(s, s.paused & leaving, Departure.VoluntaryExit);
        _ordered(s, s.exits & ~s.paused & leaving, Departure.VoluntaryExit);
        // A staged authority is an optional departure and arrival. Never
        // discard earlier feasible work because it cannot also fit.
        for (uint256 i = 0; i < s.old.length && s.rebound != 0; ++i) {
            uint256 bit = 1 << i;
            if ((s.rebound & ~s.departed & ~s.q.underbonded) & bit == 0) continue;
            s.requested = true;
            if (!_enter(s, 48 + i)) continue;
            // A new binding changes authority but keeps the member.
            uint256 lost = s.base.lostMask;
            s.base.lostMask = lost & ~bit;
            s.oldBit[s.index[i]] = 0;
            if (!_fit(s, s.members, s.departed | bit, s.departures + 1, s.arrivals + 1, s.index[i]))
            {
                s.base.lostMask = lost;
                s.oldBit[s.index[i]] = bit;
                continue;
            }
            s.departed |= bit;
            ++s.departures;
            ++s.arrivals;
            s.result.departures[i] = uint8(Departure.AuthorizedRebinding);
        }
        while (s.old.length - s.departures + s.arrivals < s.base.maxSeats) {
            if (!_enter(s, 80 + s.arrivals) || !_withBid(s, s.old.length, Departure.Retained)) {
                return;
            }
        }
        if ((c.poor | s.exits | s.paused) & ~s.departed != 0) return;
        for (uint256 k = 0; k < s.applicants && !s.stopped; ++k) {
            uint256 j = s.rank[k];
            if (s.members & (1 << j) != 0) continue;
            uint256 lowest = s.old.length;
            uint256 least = type(uint256).max;
            for (uint256 i = 0; i < s.old.length; ++i) {
                if ((c.healthy & ~s.departed) & (1 << i) == 0) continue;
                uint256 principal = s.q.offers[s.index[i]].principal;
                if (principal <= least) {
                    lowest = i;
                    least = principal;
                }
            }
            if (lowest == s.old.length || s.q.offers[j].principal <= least) break;
            s.requested = true;
            if (_enter(s, 96 + k)) {
                _attempt(s, lowest, j, _reason(s, 1 << lowest, Departure.HigherBid));
            }
        }
    }

    // Healthy, unbarred survivors still have their installed allocation.
    // Try the same increment for each, clipped at its own backed maximum.
    // Step zero restores that allocation after rejection or a page break.
    function _common(State memory s, uint256 healthy) private pure {
        if (!_enter(s, 95)) return;
        uint256 step = 0;
        for (uint256 i = 0; i < s.old.length; ++i) {
            if (healthy & (1 << i) == 0) continue;
            uint256 j = s.index[i];
            uint256 gap = s.maximum[j] - s.units[j];
            if (gap > step) step = gap;
        }
        // At most ten trials, whatever the values in force.
        uint256 less = (step + 9) / 10;
        while (true) {
            for (uint256 i = 0; i < s.old.length; ++i) {
                if (healthy & (1 << i) == 0) continue;
                uint256 j = s.index[i];
                uint256 award = s.old[i].rawWeight + step;
                s.units[j] = award < s.maximum[j] ? award : s.maximum[j];
            }
            if (step == 0) return;
            if (_test(s, s.members, s.departed, s.departures, s.arrivals)) {
                if (s.departures + s.arrivals != 0) return;
                for (uint256 i = 0; i < s.old.length; ++i) {
                    if (s.trial.raw[i] != s.old[i].rawWeight) s.resized = true;
                }
                return;
            }
            step = s.stopped || step < less ? 0 : step - less;
        }
    }

    /// Bring every seat above the limit down to it, in one trial. If the change
    /// limits forbid that, all keep their weight and the next sweep tries again.
    function _lower(State memory s, uint256 over) private pure {
        if (over == 0 || !_enter(s, 94)) return;
        for (uint256 pass = 0; pass < 2; ++pass) {
            for (uint256 i = 0; i < s.old.length; ++i) {
                if (over & (1 << i) == 0) continue;
                uint256 j = s.index[i];
                // Not maximum: with a staged key that is the entry level of the new key.
                s.units[j] = pass == 0 ? s.limit : s.old[i].rawWeight;
            }
            if (pass == 0 && _test(s, s.members, s.departed, s.departures, s.arrivals)) {
                s.resized = true;
                s.over = 0;
                return;
            }
        }
    }

    function _resize(State memory s, uint256 todo) private pure {
        for (uint256 i = 0; i < s.old.length; ++i) {
            uint256 bit = 1 << i;
            if (todo & bit == 0 || !_enter(s, 64 + i)) continue;
            uint256 j = s.index[i];
            uint256 before = s.units[j];
            if (s.base.proven & bit != 0) {
                // _fit already tried reductions with turnover.
                if (s.departures + s.arrivals != 0) continue;
                s.units[j] = 1;
            } else if (s.result.classes.healthy & ~s.base.carryMask & bit != 0) {
                if (before == s.maximum[j]) continue;
                s.units[j] = s.fine ? before + 1 : s.maximum[j];
            }
            if (s.units[j] == before) continue;
            if (
                _test(s, s.members, s.departed, s.departures, s.arrivals)
                    && (s.departures + s.arrivals != 0 || s.trial.raw[i] != s.old[i].rawWeight)
            ) {
                s.resized = true;
            } else {
                s.units[j] = before;
            }
        }
    }

    function _run(State memory s, bool boundary) private pure {
        uint256 bars = s.q.excluded | s.q.underbonded;
        bool routine = s.result.mode == Mode.Routine;
        // A bar survives an Ack in Evidence. Never require several departures
        // to fit one turnover budget. Repair may still touch only silent seats.
        // Silence follows the member across reason priorities. Only a
        // voluntary exit can use the wait, even if the offer is paused.
        s.waited &= ~(bars | s.governance);
        s.base.lostMask |= s.base.proven | s.waited;
        s.base.carryMask = bars | s.paused | s.exits | (routine ? s.rebound : s.changed);
        uint256 silent = s.result.classes.silent;
        _ordered(s, routine ? s.q.excluded : s.q.excluded & silent, Departure.Retained);
        // A failed exclusion stays marked. It cannot veto work that
        // changes the next election's roster, budget or governance.
        if (routine) {
            for (uint256 i = 0; i < s.q.removals.length; ++i) {
                _depart(s, _oldIndex(s.old, s.q.removals[i].id), Departure.GovernanceRemoval);
            }
        }
        _ordered(s, silent & ~s.departed & ~s.q.excluded & ~s.waited, Departure.PoorService);
        if (routine) {
            // Members below the minimum bond, smallest first, once scheduled and
            // silent members had their turn. They stay while they don't fit.
            _ordered(s, bars & ~s.q.excluded & ~s.departed, Departure.BondIneligible);
            _routine(s);
            _lower(s, s.over & ~s.departed);
            uint256 survivors = ~s.departed & (~s.over | s.base.proven);
            if (s.fine) {
                _resize(s, survivors & s.base.proven);
                survivors &= s.result.classes.healthy & ~s.base.carryMask;
                _common(s, survivors);
            }
            _resize(s, survivors);
        }
        // A failed optional request stays pending. Independent scheduled work
        // can still bind in Routine, subject to all final eligibility and limits checks.
        if (
            !s.resized && s.departures + s.arrivals == 0
                && !(s.result.mode == Mode.Routine
                    && (boundary || (s.changed != 0 && !s.requested)))
        ) {
            s.result.reason = s.requested ? Reason.Infeasible : Reason.NoChange;
            return;
        }
        // The accepted prefix has its own final check outside the page.
        s.bounded = false;
        if (!_test(s, s.members, s.departed, s.departures, s.arrivals)) {
            s.result.departures = new uint8[](s.old.length);
            s.result.reason = Reason.Infeasible;
            return;
        }
        s.result.primary = new Pick[](s.trial.n);
        uint256 index = 0;
        for (uint256 j = 0; j < s.q.offers.length; ++j) {
            if (s.members & (1 << j) == 0) continue;
            // At most 20 offers and convert enforces a uint64 sum.
            // forge-lint: disable-start(unsafe-typecast)
            s.result.primary[index] =
                Pick(uint8(j), uint64(s.trial.raw[index]), uint64(s.trial.votes[index]));
            // forge-lint: disable-end(unsafe-typecast)
            ++index;
        }
        s.result.reason = Reason.Reserved;
    }

    /// @dev Everything about the inputs that needs the evidence: policy, gate, roster and classes.
    function open(
        PolicySpec memory p,
        Seat[] memory old,
        Queue memory q,
        Gate memory gate,
        bytes32 origin,
        QualityEvidence memory e
    ) internal pure returns (Decision memory result) {
        Service.validate(p);
        result.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), p));
        Service.checkGate(gate, origin, e, result.policyDigest);
        Limits.Trial memory t;
        Limits.load(old, p, t, false);
        (result.classes, result.mode) = Service.classify(old, e, p);
        result.queueDigest = keccak256(abi.encode(keccak256("unicity.vr.queue.v1"), q));
        result.evidenceDigest = keccak256(abi.encode(keccak256("unicity.vr.evidence.v1"), e));
    }

    /// @dev The caller has passed the inputs through open.
    function decide(
        PolicySpec memory p,
        Seat[] memory old,
        Queue memory q,
        Clock memory nowClock,
        Decision memory result,
        bool boundary,
        uint16 changed,
        uint16 rebound,
        uint16 proven,
        uint160 resume,
        State memory s
    ) internal pure returns (Decision memory, uint256) {
        s.bounded = p.maxVotingStake != type(uint128).max;
        s.fine = s.bounded && p.maxVotingStake > 4 * uint256(p.bondUnit);
        s.floor = s.grid = 1;
        s.limit = p.maxVotingStake / p.bondUnit;
        if (s.fine) {
            s.floor = p.minBond / p.bondUnit;
            uint256 range = s.limit - s.floor;
            if (range != 0) s.grid = (range + 1) / 2;
        }

        s.changed = changed;
        s.rebound = rebound & ~q.excluded;
        s.old = old;
        s.q = q;
        // Disjoint sweeps. On completion clear only the active sweep.
        // On interruption _test saves both, excluding the unfinished action.
        // The high two masks are read from the previous completed
        // measurement. They are never persisted as page progress.
        // forge-lint: disable-next-line(unsafe-typecast)
        s.done = uint128(resume);
        result.resume = s.done & (result.mode == Mode.Routine ? REPAIR : ~REPAIR);
        result.departures = new uint8[](old.length);
        s.result = result;
        _prepare(s, p, nowClock);
        if (result.mode == Mode.Hold) {
            result.resume = s.done;
            result.reason = Reason.Hold;
            return (result, 0);
        }
        s.base = Limits.base(old, p, result.classes, result.mode, true);
        s.base.lostMask = result.classes.silent;
        if (result.mode == Mode.Routine) {
            s.base.lostMask &= resume >> 128;
            s.waited = s.exits & (resume >> 144);
        }
        s.base.excluded = q.excluded;
        s.base.proven = proven & q.excluded;
        _run(s, boundary);
        return (s.result, s.trials);
    }

    function select(
        PolicySpec memory p,
        Seat[] memory old,
        Queue memory q,
        Gate memory gate,
        bytes32 origin,
        QualityEvidence memory e,
        bool boundary,
        uint16 changed,
        uint16 rebound,
        uint16 proven,
        uint160 resume,
        State memory s
    ) internal pure returns (Decision memory, uint256) {
        Decision memory result = open(p, old, q, gate, origin, e);
        return
            decide(p, old, q, gate.nowClock, result, boundary, changed, rebound, proven, resume, s);
    }
}

/// @notice The trials alone. Reached from the engine, which pins this contract and has checked the inputs.
contract QualitySelectionCore {
    function decide(
        PolicySpec memory p,
        Seat[] memory old,
        Queue memory q,
        Clock memory nowClock,
        Classes memory classes,
        Mode mode,
        bool boundary,
        uint16 changed,
        uint16 rebound,
        uint16 proven,
        uint160 resume
    ) external pure returns (Decision memory, uint256) {
        Decision memory result;
        result.classes = classes;
        result.mode = mode;
        QualitySelection.State memory state;
        return QualitySelection.decide(
            p, old, q, nowClock, result, boundary, changed, rebound, proven, resume, state
        );
    }
}

/// @notice Stateless host. Integration must derive gate, origin, queue and O from
/// authenticated state before invoking this code. No calls to the prior selector.
contract QualitySelectionEngine {
    QualitySelectionCore public immutable CORE;

    constructor() {
        CORE = new QualitySelectionCore();
    }

    /// @dev The registry independently authenticates the scheduled boundary.
    function select(
        PolicySpec memory p,
        Seat[] memory old,
        Queue memory q,
        Gate memory gate,
        bytes32 origin,
        QualityEvidence memory e,
        bool boundary,
        uint16 changed,
        uint16 rebound,
        uint16 proven,
        uint160 resume
    ) external view returns (Decision memory result, uint256 trials) {
        if (
            proven & ~q.excluded != 0 || rebound & ~changed != 0
                || uint256(changed) >> old.length != 0 || msg.data.length > 4 + 758 * 32
                || old.length > 16 || q.offers.length > 20 || q.removals.length > 4
                || e.rows.length > 16
        ) revert InvalidSnapshot();
        if (
            keccak256(msg.data[4:])
                != keccak256(
                    abi.encode(
                        p, old, q, gate, origin, e, boundary, changed, rebound, proven, resume
                    )
                )
        ) revert InvalidSnapshot();
        Decision memory opened = QualitySelection.open(p, old, q, gate, origin, e);
        (result, trials) = CORE.decide(
            p,
            old,
            q,
            gate.nowClock,
            opened.classes,
            opened.mode,
            boundary,
            changed,
            rebound,
            proven,
            resume
        );
        result.policyDigest = opened.policyDigest;
        result.queueDigest = opened.queueDigest;
        result.evidenceDigest = opened.evidenceDigest;
    }
}
