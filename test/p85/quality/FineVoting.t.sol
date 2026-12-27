// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import "./QualityBase.sol";

contract FineVotingTest is QualityBase {
    function _input(uint256 n, uint256 count) private pure returns (Input memory x) {
        x = sample(n, count, false);
        x.p.bondUnit = 10 ether;
        x.p.minBond = 100 ether;
        x.p.maxVotingStake = 200 ether;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        x.e.collectorWeight = uint64(10 * n);
        for (uint256 i; i < count; ++i) {
            x.q.offers[i].principal = 100 ether;
            if (i >= n) continue;
            x.old[i].principal = 100 ether;
            x.old[i].weight = x.old[i].rawWeight = 10;
        }
    }

    function test_twoSilentOfSevenRepairWithoutApplicants() public view {
        Input memory x = _input(7, 7);
        for (uint256 i; i < 2; ++i) {
            x.e.rows[i] = QualityRow(0, 0, 1, 0, 1, 0, 0, 0, 6, 0);
            x.e.collectorWeight -= 10;
        }
        Decision memory d = choose(x);
        assertEq(uint8(d.mode), uint8(Mode.EmergencyRepair));
        assertEq(d.primary.length, 5);
        assertEq(d.departures[0], uint8(Departure.PoorService));
        assertEq(d.departures[1], uint8(Departure.PoorService));
        _check(x, d);
    }

    function test_onlyTheExactFinePolicyExtendsTheBudget() public {
        for (uint256 i; i < 3; ++i) {
            Input memory x = _input(4, 4);
            if (i == 0) ++x.p.bondUnit;
            if (i == 1) --x.p.minBond;
            if (i == 2) ++x.p.maxVotingStake;
            vm.expectRevert(InvalidPolicy.selector);
            engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, 0, 0, 0, 0);
        }
    }

    function _check(Input memory x, Decision memory d) private pure {
        if (d.primary.length == 0) return;
        Seat[] memory next = new Seat[](d.primary.length);
        for (uint256 i; i < next.length; ++i) {
            Pick memory pick = d.primary[i];
            Offer memory o = x.q.offers[pick.offerIndex];
            next[i].id = o.id;
            next[i].generation = o.generation;
            next[i].principal = o.principal;
            next[i].weight = pick.weight;
            next[i].rawWeight = pick.rawWeight;
            if (pick.offerIndex >= x.old.length) {
                assertTrue(pick.weight == 10 || pick.weight == 15 || pick.weight == 20);
            }
        }
        assertTrue(
            Limits.checkProven(
                x.p,
                x.old,
                next,
                x.old,
                d.classes,
                d.mode,
                d.departures,
                true,
                x.q.excluded,
                x.q.excluded
            )
        );
    }

    function test_oneThroughAllRaisingAtEachSize() public {
        uint256 high;
        uint256 most;
        for (uint256 n = 4; n <= 16; ++n) {
            Input memory x = _input(n, n == 16 ? 20 : n);
            for (uint256 k = 1; k <= n; ++k) {
                x.q.offers[k - 1].principal = 200 ether;
                vm.cool(address(engine));
                uint256 g = gasleft();
                (Decision memory d, uint256 trials) = callEngine(x);
                uint256 used = g - gasleft();
                if (used > high) high = used;
                if (trials > most) most = trials;
                assertEq(d.resume, 0);
                _check(x, d);
                if (k == n) {
                    for (uint256 i; i < n; ++i) {
                        assertEq(d.primary[i].weight, 20);
                    }
                }
                if (n == 16 && k == 5) {
                    for (uint256 i; i < n; ++i) {
                        assertEq(d.primary[i].weight, i < 5 ? 20 : 10);
                    }
                    emit log_named_uint("16 seats, 20 offers, five raises", used);
                }
            }
        }
        emit log_named_uint("maximum cold selection gas", high);
        emit log_named_uint("maximum trials including final", most);
    }

    function test_pagesFinishActionsAcrossDeparturesAndRaises() public {
        Input memory x = _input(16, 20);
        for (uint256 i; i < 16; ++i) {
            x.q.offers[i].principal = 200 ether;
        }
        x.q.excluded = 15;
        x.q.removals = new ChangeRef[](4);
        for (uint64 i; i < 4; ++i) {
            x.q.removals[i] = ChangeRef(i + 1, i + 5, 1, 1, bytes32("remove"));
        }
        x.q.offers[16].principal = 210 ether;
        x.q.offers[17].principal = 200 ether;
        x.q.offers[18].principal = 190 ether;
        x.q.offers[19].principal = 150 ether;
        uint128 done;
        uint256 pages;
        do {
            vm.cool(address(engine));
            uint256 g = gasleft();
            (Decision memory d, uint256 trials) = engine.select(
                x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, 0, 0, x.q.excluded, done
            );
            emit log_named_uint("mixed page", g - gasleft());
            assertLe(trials, 33);
            _check(x, d);
            if (d.resume != 0) {
                assertEq(done & d.resume, done);
                assertGt(d.resume, done);
            }
            done = d.resume;
            assertLe(++pages, 112);
        } while (done != 0);
        assertGe(pages, 1);
    }

    function test_raiseAlongsideGrowthExitAndDisplacement() public view {
        for (uint256 k; k < 3; ++k) {
            uint256 n = k == 2 ? 16 : 12;
            Input memory x = _input(n, n + 1);
            x.q.offers[0].principal = 200 ether;
            x.q.offers[n].principal = 190 ether;
            if (k == 1) x.q.offers[1].exitPending = true;
            Decision memory d = choose(x);
            _check(x, d);
            assertEq(d.primary.length, k == 0 ? n + 1 : n);
            assertEq(d.primary[d.primary.length - 1].offerIndex, n);
            assertLe(d.primary[d.primary.length - 1].weight, 15);
            if (k == 1) assertEq(d.departures[1], uint8(Departure.VoluntaryExit));
            if (k == 2) assertEq(d.departures[n - 1], uint8(Departure.HigherBid));
        }
    }

    function test_unmeasuredExitAndExcludedDoNotShareTheRaise() public view {
        Input memory x = _input(16, 16);
        for (uint256 i; i < 16; ++i) {
            x.q.offers[i].principal = 200 ether;
        }
        x.e.rows[0].evmTurns = x.e.rows[0].evmSuccesses = 0;
        x.q.offers[1].exitPending = true;
        x.q.excluded = 4;
        Decision memory d = choose(x);
        _check(x, d);
        assertGt(d.primary.length, 0);
        for (uint256 i; i < d.primary.length; ++i) {
            if (d.primary[i].offerIndex < 3) assertLe(d.primary[i].weight, 10);
        }
    }

    function test_holdAndRepairNeverRaise() public view {
        Input memory x = _input(5, 6);
        x.q.offers[0].principal = 200 ether;
        x.e.rows[3] = QualityRow(0, 0, 1, 0, 1, 0, 0, 0, 6, 0);
        x.e.collectorWeight -= 10;
        Decision memory d = choose(x);
        assertEq(uint8(d.mode), uint8(Mode.EmergencyRepair));
        _check(x, d);
        assertEq(d.primary[0].weight, 10);
        x.e.rows[1].evmSuccesses = x.e.rows[2].evmSuccesses = 4;
        d = choose(x);
        assertEq(uint8(d.mode), uint8(Mode.Hold));
        assertEq(d.primary.length, 0);
    }
}
