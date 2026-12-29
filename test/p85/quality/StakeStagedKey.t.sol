// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

/// A member above a lowered limit has a new key staged. If the key change does not fit, it is lowered to the limit like the others.
contract StakeStagedKeyTest is QualityBase {
    function _input(uint256 limit) private pure returns (Input memory x) {
        x = sample(6, 6, false);
        x.p.bondUnit = 10 ether;
        x.p.minBond = 100 ether;
        x.p.maxVotingStake = uint128(limit * 10 ether);
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        for (uint256 i; i < 6; ++i) {
            x.old[i].rawWeight = x.old[i].weight = 20;
            x.old[i].principal = x.q.offers[i].principal = 200 ether;
        }
        x.e.collectorWeight = 120;
    }

    function _run(Input memory x, uint16 staged, Departure expected, uint256 votes, uint256 seats)
        private
        view
    {
        if (staged != 0) x.q.offers[1].bindingRef = bytes32("new key");
        (Decision memory d,) =
            engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, staged, staged, 0, 0);
        assertEq(uint256(d.reason), uint256(Reason.Reserved));
        assertEq(d.primary.length, seats);
        assertEq(d.departures[1], uint8(expected));
        Seat[] memory next = new Seat[](d.primary.length);
        for (uint256 i; i < next.length; ++i) {
            Pick memory pick = d.primary[i];
            Offer memory o = x.q.offers[pick.offerIndex];
            next[i].id = o.id;
            next[i].generation = o.generation;
            next[i].principal = o.principal;
            next[i].weight = pick.weight;
            next[i].rawWeight = pick.rawWeight;
            if (pick.offerIndex == 1 && expected == Departure.AuthorizedRebinding) {
                next[i].rootKeyHash = o.bindingRef;
            }
        }
        assertTrue(
            Limits.checkProven(
                x.p, x.old, next, x.old, d.classes, d.mode, d.departures, true, 0, 0
            ),
            "roster refused"
        );
        for (uint256 i; i < next.length; ++i) {
            assertEq(next[i].rawWeight, next[i].id == 2 ? votes : x.p.maxVotingStake / x.p.bondUnit);
        }
    }

    function _removal(Input memory x) private pure {
        x.q.removals = new ChangeRef[](1);
        x.q.removals[0] = ChangeRef(1, 1, 1, 1, bytes32("remove"));
    }

    // Member 1 uses the only change of the election. Member 2 keeps its key and takes the full limit.
    function test_stagedKeyAndLowering() public view {
        Input memory x = _input(15);
        _removal(x);
        _run(x, 2, Departure.Retained, 15, 5);

        x = _input(15);
        _removal(x);
        _run(x, 0, Departure.Retained, 15, 5);

        x = _input(16);
        _removal(x);
        _run(x, 2, Departure.Retained, 16, 5);

        x = _input(15);
        x.q.offers[0].exitPending = true;
        x.q.offers[0].exitAt = Position(1, 0);
        _run(x, 2, Departure.Retained, 15, 5);

        x = _input(15);
        // Member 1 does not serve, but its departure does not fit either.
        x.e.rows[0].evmTurns = x.e.rows[0].evmSuccesses = 0;
        _run(x, 2, Departure.Retained, 15, 6);
    }

    function test_rebindingUsesEntryLevel() public view {
        _run(_input(15), 2, Departure.AuthorizedRebinding, 13, 6);
    }
}
