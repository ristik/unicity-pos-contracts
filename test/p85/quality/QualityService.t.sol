// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import "./QualityBase.sol";

contract QualityServiceTest is QualityBase {
    function test_priorityByFullPrincipalThenPositionThenIdentity() public view {
        Input memory x = sample(4, 7, false);
        x.p.bondUnit = 100;
        x.p.minBond = 100;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        for (uint256 i; i < 7; ++i) {
            x.q.offers[i].principal = 100;
            if (i < 4) x.old[i].principal = 100;
        }
        x.q.offers[5].completeAt = Position(1, 1);
        x.q.offers[6].completeAt = Position(1, 1);
        assertEq(choose(x).primary[4].offerIndex, 5);
        x.q.offers[6].completeAt = Position(1, 0);
        assertEq(choose(x).primary[4].offerIndex, 6);
        x.q.offers[4].principal = 101;
        assertEq(choose(x).primary[4].offerIndex, 4);
        x.q.offers[4].deferNext = true;
        assertEq(choose(x).primary[4].offerIndex, 6);
        x.q.offers[6].eligibleTime = x.gate.nowClock.ucTime + 1;
        assertEq(choose(x).primary[4].offerIndex, 5);
    }

    function test_holdAtHalfAndDutyBoundaries() public view {
        Input memory x = sample(4, 5, false);
        x.q.excluded = 1;
        x.e.rows[0].evmSuccesses = 4;
        x.e.rows[1].rootSuccesses = 4;
        x.e.rows[1].nextCollectorWeight = 1;
        x.e.rows[2].lowerNum = 7;
        x.e.rows[2].lowerDen = 8;
        x.e.rows[2].evmSuccesses = 7;
        (Decision memory d, uint256 trials) = callEngine(x);
        assertEq(d.classes.healthy, 12);
        assertEq(d.classes.poor, 1);
        assertEq(d.classes.unmeasured, 0);
        assertEq(uint8(d.reason), uint8(Reason.Hold));
        assertEq(trials, 0);
        assertEq(d.departures[0], 0);
        x.e.rows[1].nextCollectorWeight = 2;
        assertEq(choose(x).classes.poorRoot, 2);
        x.e.samples--;
        for (uint256 i; i < 4; ++i) {
            x.e.rows[i].inclusions--;
        }
        d = choose(x);
        assertEq(d.classes.poor, 3);
        assertEq(d.classes.unmeasured, 12);
    }

    function test_barOrderAndRequestOrder() public view {
        Input memory x = sample(5, 6, false);
        x.q.offers[1].exitPending = x.q.offers[2].exitPending = true;
        x.q.offers[1].exitAt = Position(3, 3);
        x.q.offers[2].exitAt = Position(3, 2);
        Decision memory d = choose(x);
        assertEq(d.departures[2], 5);
        assertEq(d.departures[1], 0);
        x.q.removals = new ChangeRef[](1);
        x.q.removals[0] = ChangeRef(1, 1, 1, 1, bytes32("exclude"));
        x.e.rows[0].evmSuccesses = 0;
        assertEq(choose(x).departures[0], 3);
        x.q.underbonded = 1;
        assertEq(choose(x).departures[0], 2);
        x.q.excluded = 1;
        assertEq(choose(x).departures[0], 1);
    }

    function test_incumbentBindingsAndSnapshotOrder() public {
        Input memory x = sample(5, 6, false);
        x.q.offers[0].bindingRef = 0;
        vm.expectRevert(InvalidSnapshot.selector);
        choose(x);
        x = sample(5, 6, false);
        x.q.offers[5].id = 5;
        vm.expectRevert(InvalidSnapshot.selector);
        choose(x);
        x = sample(5, 6, false);
        x.q.removals = new ChangeRef[](2);
        x.q.removals[0] = ChangeRef(2, 1, 2, 1, bytes32("a"));
        x.q.removals[1] = ChangeRef(1, 2, 2, 1, bytes32("b"));
        vm.expectRevert(InvalidSnapshot.selector);
        choose(x);
    }

    function test_completionBreaksAndOneCompletedDeferral() public pure {
        Offer memory a = sample(4, 5, false).q.offers[4];
        Offer memory b = sample(4, 5, false).q.offers[4];
        Position memory pos = Position(13, 0);
        assertEq(Service.completedAt(a, b, pos).blockNumber, 10);
        b.consentDigest = bytes32("renewed");
        assertEq(Service.completedAt(a, b, pos).blockNumber, 13);
        b.consentDigest = 0;
        b.principal++;
        assertEq(Service.completedAt(a, b, pos).blockNumber, 13);
        b.principal--;
        b.bindingRef = bytes32("changed");
        assertEq(Service.completedAt(a, b, pos).blockNumber, 13);
        b.eligible = false;
        assertEq(Service.completedAt(a, b, pos).blockNumber, 0);
        assertEq(Service.completedAt(b, a, pos).blockNumber, 13);
        assertFalse(Service.deferral(false, false, true, false));
        assertTrue(Service.deferral(false, false, true, true));
        assertTrue(Service.deferral(true, false, false, true));
        assertFalse(Service.deferral(true, true, false, true));
    }

    function test_deadlinesAreFrozenAtAckAndBothMustPass() public pure {
        PolicySpec memory p = policy(false);
        Offer memory a = sample(4, 5, false).q.offers[4];
        Clock memory ack = Clock(10, 20);
        Service.acknowledge(a, Departure.GovernanceRemoval, ack, p);
        assertEq(a.removals, 0);
        uint256[4] memory periods = [uint256(2), 4, 8, 8];
        for (uint256 i; i < 4; ++i) {
            a.consentDigest = bytes32("consent");
            Service.acknowledge(a, Departure.PoorService, ack, p);
            assertEq(a.removals, i + 1);
            assertEq(a.eligibleProgress, 10 + 600 * periods[i]);
            assertEq(a.eligibleTime, 20 + 1200 * periods[i]);
            assertEq(a.consentDigest, 0);
            assertEq(a.completeAt.blockNumber, 0);
            assertFalse(Service.eligible(a, Clock(99999, 99999), p));
            a.eligible = true;
        }
        p = policy(true);
        assertFalse(Service.eligible(a, Clock(4809, 9620), p));
        assertFalse(Service.eligible(a, Clock(4810, 9619), p));
        assertTrue(Service.eligible(a, Clock(4810, 9620), p));
        uint64 top = type(uint64).max;
        a.removals = top - 1;
        Service.acknowledge(a, Departure.PoorService, Clock(top, top), p);
        assertEq(a.eligibleTime, uint256(top) + 8 * 604800);
        (uint256 rounds, uint256 secondsDue) =
            Service.thresholds(Clock(top, 9), Clock(10, top), p.regular);
        assertEq(rounds, uint256(top) + 302400);
        assertEq(secondsDue, uint256(top) + 604800);
    }
}
