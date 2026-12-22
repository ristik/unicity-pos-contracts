// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import "./QualityBase.sol";

contract QualityWeightsTest is QualityBase {
    // Independent monotone search for the largest feasible cap on each pass.
    function clip(uint256[16] memory x, uint256 n) private pure returns (uint256 total) {
        uint256 hi;
        for (uint256 i; i < n; ++i) {
            if (x[i] > hi) hi = x[i];
        }
        uint256 lo = 1;
        while (lo < hi) {
            uint256 mid = (hi + lo + 1) / 2;
            uint256 sum;
            for (uint256 i; i < n; ++i) {
                sum += x[i] < mid ? x[i] : mid;
            }
            if (4 * mid <= sum) lo = mid;
            else hi = mid - 1;
        }
        for (uint256 i; i < n; ++i) {
            if (x[i] > lo) x[i] = lo;
            total += x[i];
        }
    }

    function testFuzz_twoPassConversion(uint56[16] memory input, uint8 size) public pure {
        uint256 n = 4 + size % 13;
        Limits.Trial memory t;
        t.n = n;
        uint256[16] memory x;
        for (uint256 i; i < n; ++i) {
            t.units[i] = x[i] = uint256(input[i]) + 1;
        }
        uint256 actual = Limits.convert(t);
        uint256 raw = clip(x, n);
        uint256 s = raw <= 65536 ? 1 : (raw + 65535 - n) / (65536 - n);
        for (uint256 i; i < n; ++i) {
            assertEq(t.raw[i], x[i]);
            x[i] = x[i] < s ? 1 : x[i] / s;
        }
        assertEq(actual, clip(x, n));
        assertLe(actual, 65536);
        for (uint256 i; i < n; ++i) {
            assertEq(t.votes[i], x[i]);
            assertLe(4 * x[i], actual);
        }
    }

    function test_sumCheckedBeforeClipping() public pure {
        Limits.Trial memory t;
        t.n = 4;
        t.units[0] = uint256(type(uint64).max) - 3;
        t.units[1] = t.units[2] = t.units[3] = 1;
        assertEq(Limits.convert(t), 4);
        t.units[0]++;
        assertEq(Limits.convert(t), 0);
        t.units[0] = type(uint256).max;
        assertEq(Limits.convert(t), 0);
        t.units[0] = 0;
        assertEq(Limits.convert(t), 0);
    }
}
