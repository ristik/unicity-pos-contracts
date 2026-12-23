// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import "./QualityBase.sol";

contract QualityGasTest is QualityBase {
    function _failed(uint256 n) private {
        Input memory x = sample(n, 20, true);
        uint256 w;
        for (uint256 i; i < 20; ++i) {
            Offer memory o = x.q.offers[i];
            // Force both clipping and post-division rounding. No applicant fits
            // the reserve. Even removing one uncertain voter alone cannot restore it.
            o.principal = i >= n ? 1_000_000_000 + i : 10000 + i;
            if (i >= n) continue;
            x.old[i].principal = o.principal;
            o.exitPending = true;
            o.exitAt = Position(1, uint32(n - i));
            if (i < n / 2 - 1) x.e.rows[i].evmTurns = x.e.rows[i].evmSuccesses = 0;
        }
        Limits.Trial memory t;
        t.n = n;
        for (uint256 i; i < n; ++i) {
            t.units[i] = x.old[i].principal;
        }
        w = Limits.convert(t);
        for (uint256 i; i < n; ++i) {
            x.old[i].rawWeight = uint64(t.raw[i]);
            x.old[i].weight = uint64(t.votes[i]);
        }
        x.e.collectorWeight = uint64(w);
        x.q.removals = new ChangeRef[](4);
        for (uint64 i; i < 4; ++i) {
            x.q.removals[i] = ChangeRef(i + 1, i + 1, 1, 1, bytes32("remove"));
        }
        vm.cool(address(engine));
        uint256 start = gasleft();
        (Decision memory d, uint256 count) = callEngine(x);
        uint256 spent = start - gasleft();
        emit log_named_uint("seats", n);
        emit log_named_uint("trials", count);
        emit log_named_uint("gas including cold call and ABI", spent);
        emit log_named_uint("runtime bytes", address(engine).code.length);
        assertLe(address(engine).code.length, 24576);
        assertEq(uint8(d.reason), uint8(Reason.Infeasible));
        assertEq(count, n * (21 - n) + (n == 16 ? 0 : 20 - n));
    }

    // A final shrink opens a vacancy after skipping equivalent trials. All four
    // entrants fail again against that smaller roster before the final check.
    function test_lastShrinkThenFailedGrowth() public {
        Input memory x = sample(16, 20, true);
        for (uint256 i; i < 20; ++i) {
            Offer memory o = x.q.offers[i];
            if (i >= 16) {
                o.principal = 1_000_000_000 + i;
                continue;
            }
            o.exitPending = true;
            o.exitAt = Position(1, uint32(i));
            if (i == 14 || i == 15) {
                o.principal = x.old[i].principal = 2;
                x.old[i].rawWeight = x.old[i].weight = 2;
            }
            if (i < 4 || i == 15) x.e.rows[i].evmTurns = x.e.rows[i].evmSuccesses = 0;
        }
        x.e.collectorWeight = 18;
        x.q.removals = new ChangeRef[](4);
        for (uint64 i; i < 4; ++i) {
            x.q.removals[i] = ChangeRef(i + 1, i + 5, 1, 1, bytes32("remove"));
        }
        vm.cool(address(engine));
        uint256 start = gasleft();
        (Decision memory d, uint256 count) = callEngine(x);
        uint256 spent = start - gasleft();
        emit log_named_uint("including final recheck", count);
        emit log_named_uint("gas including cold call and ABI", spent);
        assertEq(count, 30);
        assertEq(d.primary.length, 15);
        assertEq(d.departures[15], 5);
    }

    function test_fullQueue() public {
        _failed(16);
    }

    function test_moreChallengers() public {
        for (uint256 i = 8; i < 16; ++i) {
            _failed(i);
        }
    }
}
