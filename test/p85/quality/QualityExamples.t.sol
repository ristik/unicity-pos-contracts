// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import "./QualityBase.sol";

contract QualityExamplesTest is QualityBase {
    function silent(Input memory x, uint256 i) private pure {
        x.e.rows[i] = QualityRow(0, 0, 1, 0, 1, 0, 0, 0, 6, 0);
        x.e.collectorWeight -= x.old[i].weight;
    }

    function test_fiveRepairShrinksAfterFailedSwap() public view {
        Input memory x = sample(5, 6, false);
        silent(x, 3);
        x.e.rows[4].rootSuccesses = 3;
        x.e.rows[4].nextCollectorWeight = 2;
        x.q.offers[0].exitPending = true;
        (Decision memory d, uint256 trials) = callEngine(x);
        assertEq(uint8(d.mode), uint8(Mode.EmergencyRepair));
        assertEq(d.classes.silent, 8);
        assertEq(d.classes.poorRoot, 16);
        assertEq(d.departures[3], 4);
        assertEq(d.departures[0], 0);
        assertEq(d.primary.length, 4);
        assertEq(d.primary[3].offerIndex, 4);
        assertEq(trials, 3); // failed swap, shrink, final recheck
        x.q.excluded = 1;
        d = choose(x);
        // The non-silent exclusion remains pending during silent-only repair.
        assertEq(d.primary.length, 4);
        assertEq(d.departures[0], 0);
        assertEq(d.departures[3], 4);
    }

    // A governed network needs at least ten votes per minimum bond.
    // With unit votes neither individual removal improves the repair margin.
    function test_coarseProfileTwoSilentOfSevenWithoutApplicants() public view {
        Input memory x = sample(7, 7, false);
        silent(x, 0);
        silent(x, 4);
        Decision memory d = choose(x);
        assertEq(uint8(d.mode), uint8(Mode.EmergencyRepair));
        assertEq(uint8(d.reason), uint8(Reason.Infeasible));
    }

    function test_twoSilentCanBeReplacedWithoutRootOpportunities() public view {
        Input memory x = sample(7, 10, false);
        silent(x, 0);
        silent(x, 4);
        Decision memory d = choose(x);
        assertEq(d.classes.silent, 17);
        assertEq(d.classes.poorRoot, 0);
        assertEq(d.primary.length, 7);
        assertEq(d.departures[0], 4);
        assertEq(d.departures[4], 4);
        assertEq(d.primary[6].offerIndex, 8);
        // One silent seat at four seats cannot shrink. No displacement fallback.
        x = sample(4, 4, false);
        silent(x, 0);
        d = choose(x);
        assertEq(uint8(d.mode), uint8(Mode.EmergencyRepair));
        assertEq(uint8(d.reason), uint8(Reason.Infeasible));
    }

    function test_exclusionDoesNotHidePoorServiceWhenReserveExhausted() public view {
        Input memory x = sample(7, 9, false);
        x.q.excluded = 6;
        x.e.rows[1].evmSuccesses = x.e.rows[2].evmSuccesses = 0;
        Decision memory d = choose(x);
        assertEq(d.primary.length, 7);
        assertEq(d.departures[1], 1);
        assertEq(d.departures[2], 0);
        x.e.rows[3].evmTurns = x.e.rows[3].evmSuccesses = 0;
        assertEq(choose(x).primary.length, 0);
    }

    function test_poorSwapUsesActualReplacementWeight() public view {
        Input memory x = sample(5, 6, false);
        for (uint256 i; i < 5; ++i) {
            uint64 u = i < 3 ? 20000 : (i == 3 ? 10001 : 9999);
            x.old[i].principal = x.q.offers[i].principal = u;
            x.old[i].rawWeight = u;
            x.old[i].weight = i < 3 ? 9999 : u / 2;
        }
        x.e.collectorWeight = 39996;
        x.q.excluded = 24;
        x.e.rows[3].evmSuccesses = x.e.rows[4].evmSuccesses = 0;
        x.q.offers[5].principal = 10002;
        // The installed poor weight exceeds the ordinary reserve.
        (Decision memory d,) =
            engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, 0, 0, 0, 0);
        assertEq(d.primary.length, 5);
        assertEq(d.departures[3], 1);
        assertEq(d.primary[4].weight, 5001);
        d = choose(x);
        assertEq(d.primary.length, 5);
        assertEq(d.departures[3], 1);
        assertEq(d.departures[4], 0);
        assertEq(d.primary[4].weight, 5001);
        x.q.offers[5].principal = 8000;
        d = choose(x);
        assertEq(d.primary[4].weight, 4000);
        // A fixed 5005-vote replacement would erode the margin. It
        // becomes feasible only by reducing the other proven offender.
        Limits.Base memory b = Limits.base(x.old, x.p, d.classes, d.mode, true);
        b.proven = b.excluded = 24;
        Limits.Trial memory t;
        t.n = 5;
        for (uint256 i; i < 4; ++i) {
            uint256 k = i == 3 ? 4 : i;
            t.bit[i] = 1 << k;
            t.units[i] = x.old[k].rawWeight;
            t.prior[i] = x.old[k].weight;
        }
        t.units[4] = x.q.offers[5].principal = 10010;
        t.capped = 0;
        assertFalse(Limits.feasible(b, t, 8, 1, 1, true));
        assertEq(t.votes[4], 5005);
        d = choose(x);
        assertEq(d.departures[3], 1);
        assertEq(d.primary[3].weight, 1);
        assertEq(d.primary[4].weight, 10010);
    }

    function test_rebindingCannotVetoMandatoryDeparture() public view {
        Input memory x = sample(7, 8, false);
        x.q.excluded = 1;
        x.q.offers[1].bindingRef = bytes32("staged");
        (Decision memory d,) =
            engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, 2, 2, 1, 0);
        assertEq(d.primary.length, 7);
        assertEq(d.departures[0], 1);
        assertEq(d.departures[1], 0);
    }

    function test_heaviestMandatoryDepartureBeforeLowerId() public view {
        Input memory x = sample(8, 9, false);
        x.old[6].principal = x.q.offers[6].principal = 2;
        x.old[6].rawWeight = x.old[6].weight = 2;
        x.e.collectorWeight = 9;
        x.q.excluded = 65;
        Decision memory d = choose(x);
        assertEq(d.departures[6], 1);
        assertEq(d.departures[0], 0);
    }

    function test_exhaustedReserveOnlyForSingleServiceSwap() public view {
        Input memory x = sample(7, 9, false);
        x.e.rows[1].evmSuccesses = 0;
        x.e.rows[2].evmSuccesses = 0;
        Decision memory d = choose(x);
        assertEq(uint8(d.mode), uint8(Mode.Routine));
        assertEq(d.departures[1], 4);
        assertEq(d.departures[2], 0);
        assertEq(d.primary.length, 7);
        assertEq(d.primary[6].offerIndex, 7);
        x.e.rows[3].evmTurns = x.e.rows[3].evmSuccesses = 0;
        assertEq(choose(x).primary.length, 0);
        x.e.rows[3].evmTurns = x.e.rows[3].evmSuccesses = 8;
        x.q.removals = new ChangeRef[](2);
        x.q.removals[0] = ChangeRef(1, 2, 1, 1, bytes32("remove"));
        x.q.removals[1] = ChangeRef(2, 3, 1, 1, bytes32("remove"));
        d = choose(x);
        assertEq(d.primary.length, 7);
        assertEq(d.departures[1], uint8(Departure.GovernanceRemoval));
    }

    function test_exceptionCannotConsumeUnusedReserveOrPayForTwoSwaps() public pure {
        Input memory x = sample(16, 16, false);
        Seat[] memory next = sample(16, 16, false).old;
        for (uint64 i; i < 16; ++i) {
            next[i].id = i + 2;
        }
        next[15].principal = 6;
        next[15].rawWeight = next[15].weight = 5;
        Classes memory c;
        c.poor = c.poorEvm = 3;
        uint8[] memory why = new uint8[](16);
        why[0] = 4;
        // The applicant plus the retained poor vote consumes all six votes
        // of the new fault allowance, but the original still had three spare.
        assertFalse(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, true));
        c.poor = c.poorEvm = 31;
        assertFalse(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, true));
        next[15].principal = next[15].rawWeight = next[15].weight = 1;
        assertTrue(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, true));
        for (uint64 i; i < 16; ++i) {
            next[i].id++;
        }
        why[1] = 3;
        assertFalse(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, true));
    }

    function test_displacementAndTurnoverBoundary() public view {
        Input memory x = sample(16, 20, true);
        assertEq(choose(x).primary.length, 0);
        x.q.offers[16].principal = 6;
        Decision memory d = choose(x);
        assertEq(d.primary[15].weight, 5);
        assertEq(d.primary[15].rawWeight, 5);
        assertEq(d.departures[15], 6);
        x.q.offers[16].principal = 1;
        for (uint256 i; i < 5; ++i) {
            x.q.offers[i].exitPending = true;
        }
        d = choose(x);
        assertEq(d.primary.length, 16);
        assertEq(d.primary[0].offerIndex, 4);
        for (uint256 i; i < 4; ++i) {
            assertEq(d.departures[i], 5);
        }
        assertEq(d.departures[4], 0);
    }

    function test_unequalShrinkRefused() public view {
        Input memory x = sample(5, 5, false);
        for (uint256 i; i < 3; i++) {
            x.old[i].weight = x.old[i].rawWeight = 2;
            x.old[i].principal = x.q.offers[i].principal = 2;
        }
        x.e.collectorWeight = 8;
        x.q.offers[0].exitPending = true;
        assertEq(uint8(choose(x).reason), uint8(Reason.Infeasible));
    }

    function test_narrowedMinimumAllowsGrowthAndExactReturn() public view {
        Input memory x = sample(7, 8, false);
        Seat[] memory eight = sample(8, 8, false).old;
        Seat[] memory recovery = sample(7, 7, false).old;
        // Enter the range, then test a larger gap where one step cannot reach it.
        for (uint8 minimum = 8; minimum <= 9; ++minimum) {
            x.p.minSeats = minimum;
            x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
            Decision memory d = choose(x);
            assertEq(d.primary.length, 8);
            assertTrue(
                Limits.check(x.p, x.old, eight, recovery, d.classes, d.mode, d.departures, true)
            );
            assertFalse(
                Limits.check(x.p, x.old, x.old, recovery, d.classes, d.mode, d.departures, true)
            );
            recovery[0].exposureDigest = bytes32("different");
            assertFalse(
                Limits.check(x.p, x.old, eight, recovery, d.classes, d.mode, d.departures, true)
            );
            recovery[0].exposureDigest = bytes32(0);
        }
    }

    function test_narrowedMaximumAllowsShrinkAndExactReturn() public view {
        Input memory x = sample(9, 9, false);
        x.q.offers[8].exitPending = true;
        Seat[] memory eight = sample(8, 8, false).old;
        Seat[] memory recovery = sample(9, 9, false).old;
        for (uint8 maximum = 8; maximum >= 7; --maximum) {
            x.p.maxSeats = maximum;
            x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
            Decision memory d = choose(x);
            assertEq(d.primary.length, 8);
            assertEq(d.departures[8], uint8(Departure.VoluntaryExit));
            assertTrue(
                Limits.check(x.p, x.old, eight, recovery, d.classes, d.mode, d.departures, true)
            );
            assertFalse(
                Limits.check(x.p, x.old, x.old, recovery, d.classes, d.mode, new uint8[](9), true)
            );
        }
    }

    function test_returnUsesAcknowledgedWeightsAndExactExposure() public pure {
        Input memory x = sample(6, 6, false);
        Seat[] memory seven = sample(7, 7, false).old;
        Classes memory c;
        uint8[] memory why = new uint8[](6);
        assertTrue(Limits.check(x.p, x.old, seven, x.old, c, Mode.Routine, why, true));
        Seat[] memory wrong = sample(6, 6, false).old;
        wrong[0].exposureDigest = bytes32("new");
        assertFalse(Limits.check(x.p, x.old, seven, wrong, c, Mode.Routine, why, true));
        why = new uint8[](7);
        why[6] = 3;
        assertFalse(Limits.check(x.p, seven, x.old, seven, c, Mode.Routine, why, true));
    }

    function test_authorityVersusPayeeAndNativeReasons() public pure {
        Input memory x = sample(5, 5, false);
        Seat[] memory next = sample(5, 5, false).old;
        Classes memory c;
        uint8[] memory why = new uint8[](5);
        next[1].payee = address(1);
        assertTrue(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, true));
        next[1].evmKeyHash = bytes32("other");
        assertFalse(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, true));
        why[1] = 7;
        assertTrue(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, true));
        assertFalse(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, false));
        next = sample(4, 4, false).old;
        why[1] = 0;
        why[4] = 5;
        assertFalse(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, false));
        why[4] = 3;
        assertTrue(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, false));
        c.healthy = 31;
        assertFalse(Limits.check(x.p, x.old, next, x.old, c, Mode.Routine, why, false));
    }
}
