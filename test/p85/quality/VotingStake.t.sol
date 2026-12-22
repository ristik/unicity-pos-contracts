// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

contract VotingStakeTest is QualityBase {
    function _roster(uint256 n, uint256 offers) private pure returns (Input memory x) {
        x = sample(n, offers, false);
        x.p.maxVotingStake = 2;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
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
            engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, 0, 0, 0);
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
}
