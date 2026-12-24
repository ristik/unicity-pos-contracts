// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

contract VotingStakeTest is QualityBase {
    function _roster(uint256 n, uint256 offers) private pure returns (Input memory x) {
        x = sample(n, offers, false);
        x.p.maxVotingStake = 2;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
    }

    function test_singleRaiseFromOneUnitAtEveryCommitteeSize() public view {
        for (uint256 n = 4; n <= 16; ++n) {
            Input memory x = _roster(n, n);
            x.q.offers[0].principal = 2;
            Decision memory d = choose(x);
            bool promoted = n == 9 || n == 12 || n == 15;
            if (promoted) {
                assertEq(d.primary.length, n);
                assertEq(d.primary[0].weight, 2);
            } else {
                assertEq(uint8(d.reason), uint8(Reason.NoChange));
            }
        }
    }

    function test_raiseWaitsInHoldAndEmergencyRepair() public view {
        Input memory x = _roster(4, 4);
        x.q.offers[0].principal = 2;
        x.e.rows[0].evmSuccesses = x.e.rows[1].evmSuccesses = 4;
        Decision memory d = choose(x);
        assertEq(uint8(d.mode), uint8(Mode.Hold));
        assertEq(d.primary.length, 0);

        x = _roster(5, 6);
        x.q.offers[0].principal = 2;
        x.e.rows[3] = QualityRow(0, 0, 1, 0, 1, 0, 0, 0, 6, 0);
        x.e.collectorWeight--;
        d = choose(x);
        assertEq(uint8(d.mode), uint8(Mode.EmergencyRepair));
        assertEq(d.primary[0].offerIndex, 0);
        assertEq(d.primary[0].weight, 1);
    }

    function test_provenCarryThenDeparture() public view {
        Input memory x = _roster(6, 7);
        for (uint256 i = 0; i < 2; ++i) {
            x.old[i].principal = x.q.offers[i].principal = 2;
            x.old[i].rawWeight = x.old[i].weight = 2;
        }
        x.e.collectorWeight = 8;
        x.q.excluded = 1;
        (Decision memory noProof,) =
            engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, 0, 0, 0, 0);
        assertEq(noProof.primary.length, 0);
        Decision memory d = choose(x);
        assertEq(d.primary.length, 7);
        assertEq(d.primary[0].weight, 1);
        assertEq(d.primary[1].weight, 2);
        Seat[] memory next = sample(7, 7, false).old;
        next[0].principal = next[1].principal = 2;
        next[1].rawWeight = next[1].weight = 2;
        assertTrue(
            Limits.checkProven(x.p, x.old, next, x.old, d.classes, d.mode, d.departures, true, 1, 1)
        );
        assertFalse(
            Limits.checkProven(x.p, x.old, next, x.old, d.classes, d.mode, d.departures, true, 0, 1)
        );
        assertFalse(
            Limits.checkProven(x.p, x.old, next, next, d.classes, d.mode, d.departures, true, 1, 1)
        );
        x = _roster(7, 8);
        x.old = next;
        x.q.offers[0].principal = x.q.offers[1].principal = 2;
        x.e.collectorWeight = 8;
        x.q.excluded = 1;
        d = choose(x);
        assertEq(d.departures[0], 1);
    }

    function test_promotionWaitsWithoutBlockingExitThenSucceeds() public view {
        Input memory x = _roster(7, 8);
        x.old[0].principal = x.q.offers[0].principal = 2;
        x.q.offers[1].exitPending = true;
        Decision memory d = choose(x);
        assertEq(d.departures[1], 5);
        assertEq(d.primary[0].weight, 1);
        x = _roster(9, 9);
        x.old[0].principal = x.q.offers[0].principal = 2;
        d = choose(x);
        assertEq(d.primary[0].weight, 2);
    }

    function test_mixedFullQueueSkipsEquivalentFailures() public view {
        Input memory x = _roster(16, 20);
        for (uint256 i; i < 16; ++i) {
            if (i >= 14) {
                x.old[i].principal = x.q.offers[i].principal = 2;
                x.old[i].rawWeight = x.old[i].weight = 2;
            }
            x.q.offers[i].exitPending = true;
            x.q.offers[i].exitAt = Position(1, uint32(i));
            if (i < 4 || i == 15) x.e.rows[i].evmTurns = x.e.rows[i].evmSuccesses = 0;
        }
        x.e.collectorWeight = 18;
        x.q.removals = new ChangeRef[](4);
        for (uint64 i; i < 4; ++i) {
            x.q.removals[i] = ChangeRef(i + 1, i + 5, 1, 1, bytes32("remove"));
            x.q.offers[16 + i].principal = 1_000_000_000 + i;
        }
        (Decision memory d, uint256 count) = callEngine(x);
        assertEq(d.departures[15], 5);
        assertEq(d.primary.length, 15);
        assertLe(count, 20 * 3 + 2 + 1);
    }
}
