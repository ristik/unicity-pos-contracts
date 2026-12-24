// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

contract SelectionBudgetTest is QualityBase {
    function test_fineUnevenRaises() public {
        Input memory x = sample(16, 20, false);
        x.p.bondUnit = 10 ether;
        x.p.minBond = 100 ether;
        x.p.maxVotingStake = 200 ether;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        uint8[16] memory weights = [14, 18, 18, 14, 18, 15, 18, 16, 18, 18, 14, 17, 18, 15, 17, 10];
        uint8[4] memory bids = [125, 140, 150, 105];
        for (uint256 i; i < 16; ++i) {
            x.old[i].principal = uint256(weights[i]) * x.p.bondUnit;
            x.old[i].weight = x.old[i].rawWeight = weights[i];
            x.q.offers[i].principal = 200 ether;
            x.e.collectorWeight += weights[i] - 1;
        }
        for (uint256 i; i < 4; ++i) {
            x.q.offers[16 + i].principal = uint256(bids[i]) * 1 ether;
        }
        vm.cool(address(engine));
        uint256 before = gasleft();
        (Decision memory d, uint256 trials) = callEngine(x);
        uint256 used = before - gasleft();
        emit log_named_uint("fine selector including ABI", used);
        assertLt(used, 6_000_000);
        assertEq(trials, 27);
        assertEq(d.primary.length, 16);
    }

    function _page(Input memory x, uint128 done) private returns (Decision memory d, uint256 cost) {
        vm.cool(address(engine));
        uint256 before = gasleft();
        uint256 n;
        (d, n) = engine.select(
            x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, 65535, 65535, x.q.excluded, done
        );
        cost = before - gasleft();
        assertLe(n, 33);
        if (d.resume != 0) {
            assertEq(d.resume & done, done);
            assertTrue(d.resume != done);
            assertEq(n, 33);
        }
        // Independent governance survives a full page.
        assertEq(uint8(d.reason), uint8(Reason.Reserved));
        assertGe(d.primary.length, 12);
    }

    function _matrix(uint64 cap, uint256 first, uint256 end) private {
        uint256 high = 0;
        uint256 preserved = 0;
        uint256 cases = 0;
        // Every subset of uncapped sizes, remaining bids distinct above cap.
        for (uint256 h; h <= 16; ++h) {
            Input memory x = sample(16, 20, false);
            x.p.maxVotingStake = cap;
            x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
            x.q.excluded = 7;
            x.q.removals = new ChangeRef[](4);
            for (uint64 i; i < 4; ++i) {
                x.q.removals[i] = ChangeRef(i + 1, i + 5, 1, 1, bytes32("remove"));
            }
            for (uint256 i; i < 16; ++i) {
                if (i < h) {
                    x.old[i].principal = x.q.offers[i].principal = cap;
                    x.old[i].weight = x.old[i].rawWeight = cap;
                    x.e.collectorWeight += cap - 1;
                }
                x.q.offers[i].bindingRef = bytes32("new keys");
            }
            for (uint256 subset = first; subset < end; ++subset) {
                uint256 k = 16;
                for (uint128 j; j < cap; ++j) {
                    if (subset & (1 << j) != 0) x.q.offers[k++].principal = j + 1;
                }
                while (k < 20) {
                    x.q.offers[k].principal = 1000 + k;
                    ++k;
                }
                for (uint256 missing; missing <= 6; missing += 3) {
                    for (uint256 i; i < 6; ++i) {
                        x.e.rows[15 - i].evmTurns = x.e.rows[15 - i].evmSuccesses = i < missing
                            ? 0
                            : 8;
                    }
                    (Decision memory d, uint256 cost) = _page(x, 0);
                    ++cases;
                    if (cost > high) high = cost;
                    if (d.resume != 0 && d.departures[0] != 0) ++preserved;
                    // Reprice without changing the slots. Retry against the same
                    // installed assignment as after an unsuccessful handover.
                    if (d.resume != 0) {
                        uint256 original = x.q.offers[19].principal;
                        for (uint128 r = 1; d.resume != 0; ++r) {
                            assertLe(r, 116);
                            x.q.offers[19].principal = 10000 + r;
                            (d, cost) = _page(x, d.resume);
                            if (cost > high) high = cost;
                        }
                        x.q.offers[19].principal = original;
                    }
                }
            }
        }
        emit log_named_uint("first pages", cases);
        emit log_named_uint("kept exclusion on full page", preserved);
        emit log_named_uint("peak selector gas including ABI", high);
        assertGt(preserved, 0);
        assertLt(high, 4_000_000);
    }

    function test_differentBids2x() public {
        _matrix(2, 0, 4);
    }

    function test_differentBids4x_0() public {
        _matrix(4, 0, 2);
    }

    function test_differentBids4x_1() public {
        _matrix(4, 2, 4);
    }

    function test_differentBids4x_2() public {
        _matrix(4, 4, 6);
    }

    function test_differentBids4x_3() public {
        _matrix(4, 6, 8);
    }

    function test_differentBids4x_4() public {
        _matrix(4, 8, 10);
    }

    function test_differentBids4x_5() public {
        _matrix(4, 10, 12);
    }

    function test_differentBids4x_6() public {
        _matrix(4, 12, 14);
    }

    function test_differentBids4x_7() public {
        _matrix(4, 14, 16);
    }
}
