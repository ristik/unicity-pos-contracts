// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

contract SelectionResumeTest is QualityBase {
    uint256 r;
    uint256 repairs;
    uint256 newCases;

    function rnd(uint256 k) internal returns (uint256) {
        r = uint256(keccak256(abi.encode(r)));
        return r % k;
    }

    function _silent(Input memory x, uint256 i, uint256 w) internal pure {
        QualityRow memory q = x.e.rows[i];
        q.inclusions = 0;
        q.lowerNum = 0;
        q.upperNum = 0;
        q.rootTurns = 8;
        q.rootSuccesses = 0;
        q.evmTurns = 8;
        q.evmSuccesses = 0;
        q.nextCollectorWeight = uint32(w);
    }

    function one(uint256 seed, bool wide) external {
        r = seed;
        uint256 L = 2;
        uint256 n = wide ? 12 + rnd(5) : 6 + rnd(11);
        uint256 m = n + rnd(21 - n);
        Input memory x = sample(n, m, false);
        x.p.maxVotingStake = uint128(L);
        x.p.maxSeats = rnd(3) == 0 ? 16 : uint8(n);
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        uint256 w;
        for (uint256 i; i < n; ++i) {
            uint256 v = rnd(4) == 0 ? 1 + rnd(L) : 1;
            x.old[i].rawWeight = x.old[i].weight = uint64(v);
            x.old[i].principal = x.q.offers[i].principal = rnd(3) == 0 ? v : L;
            w += v;
        }
        for (uint256 i = n; i < m; ++i) {
            x.q.offers[i].principal = rnd(2) == 0 ? 1 + rnd(L) : 1000 + i;
        }
        x.e.collectorWeight = uint64(w);
        uint256 F = (w - 1) / 3;
        uint256 left = F;
        uint256 sl = F;
        uint16 changed;
        uint16 proven;
        for (uint256 i; i < n; ++i) {
            uint256 v = x.old[i].weight;
            uint16 bit = uint16(1 << i);
            uint256 k = rnd(8);
            if (k < 1 && v <= left && F - left < 3) {
                left -= v;
                x.q.excluded |= bit;
                if (rnd(4) != 0) proven |= bit;
                x.q.offers[i].eligible = false;
            } else if (k == 2 && v <= sl && sl > v + 1) {
                sl -= v;
                _silent(x, i, w);
            } else if (k == 3 && rnd(3) == 0) {
                x.e.rows[i].evmSuccesses = 0;
            } else if (k > 4) {
                changed |= bit;
                x.q.offers[i].bindingRef = bytes32("new");
            }
        }

        Decision memory d;
        uint128 resume;
        uint256 pages;
        uint128 first;
        do {
            try engine.select(
                x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, changed, changed, proven, resume
            ) returns (
                Decision memory y, uint256
            ) {
                d = y;
            } catch {
                return;
            }
            if (d.mode != Mode.Routine) return;
            resume = d.resume;
            ++pages;
            if (pages == 1) {
                first = resume;
                if (resume & 1 != 0 && d.departures[0] == 1 && d.primary.length != 0) {
                    this.fresh(x, d);
                }
            }
            require(pages < 120, "no end");
        } while (resume != 0);
        if (first == 0) return;
        // The next election needs an emergency repair: further members go silent.
        uint256 s;
        for (uint256 i; i < n; ++i) {
            if (d.classes.silent & (1 << i) != 0) s += x.old[i].weight;
        }
        for (uint256 z; z < 3 * n && s < F; ++z) {
            uint256 i = rnd(n);
            if (
                d.classes.silent & (1 << i) != 0 || s + x.old[i].weight > F
                    || x.e.rows[i].inclusions == 0
            ) continue;
            _silent(x, i, w);
            s += x.old[i].weight;
        }
        for (uint256 i; i < n; ++i) {
            if (x.e.rows[i].inclusions != 0) x.e.rows[i].evmSuccesses = 8;
        }
        Decision memory a;
        Decision memory b;
        try engine.select(
            x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, changed, changed, proven, 0
        ) returns (
            Decision memory y, uint256
        ) {
            a = y;
        } catch {
            return;
        }
        if (a.mode != Mode.EmergencyRepair || a.reason != Reason.Reserved) return;
        (b,) = engine.select(
            x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, changed, changed, proven, first
        );
        ++repairs;
        assertEq(b.resume, first | a.resume, "independent sweeps");
        b.resume = a.resume;
        assertEq(abi.encode(b), abi.encode(a), "repair changed by stale marks");
    }

    /// Seat 1 left on a page that stopped early. Its position now belongs to another member, who double-signs.
    function fresh(Input calldata y, Decision calldata d) external {
        Input memory x = y;
        uint256 n = d.primary.length;
        Input memory z = sample(n, n + 3 > 20 ? 20 : n + 3, false);
        z.p = x.p;
        z.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), z.p));
        uint256 w;
        uint16 ch;
        for (uint256 i; i < n; ++i) {
            z.old[i].principal = z.q.offers[i].principal =
            x.q.offers[d.primary[i].offerIndex].principal;
            z.old[i].rawWeight = d.primary[i].rawWeight;
            z.old[i].weight = d.primary[i].weight;
            w += d.primary[i].weight;
            if (i != 0 && i % 2 == 0) {
                ch |= uint16(1 << i);
                z.q.offers[i].bindingRef = bytes32("new");
            }
        }
        z.e.collectorWeight = uint64(w);
        z.q.excluded = 1;
        z.q.offers[0].eligible = false;
        Decision memory a;
        try engine.select(z.p, z.old, z.q, z.gate, z.e.origin, z.e, true, ch, ch, 1, 0) returns (
            Decision memory t, uint256
        ) {
            a = t;
        } catch {
            return;
        }
        if (a.departures[0] != 1) return;
        ++newCases;
        uint128 r2 = QualitySelection.remaining(d.resume, 1, 0);
        (a,) = engine.select(z.p, z.old, z.q, z.gate, z.e.origin, z.e, true, ch, ch, 1, r2);
        assertEq(a.departures[0], 1, "new exclusion deferred");
    }

    // Original qualifying cases from shards 1..3 of the 7,500-case sweep.
    // The new allowance lets some cases complete before the first page ends.
    // Use the original indices so CI need not repeat the search.
    function _replay(uint256 shard, uint16 index) private {
        this.one(uint256(keccak256(abi.encode("p", shard, uint256(index)))), index % 2 == 0);
    }

    function test_resumedSweep1() public {
        // forgefmt: disable-next-item
        uint16[49] memory cases = [
            uint16(30), 142, 188, 218, 233, 506, 551, 552, 558, 563,
            574, 588, 613, 624, 665, 688, 709, 793, 814, 932,
            1094, 1228, 1431, 1449, 1550, 1595, 1621, 1708, 1750, 1840,
            1872, 1893, 2016, 2018, 2050, 2093, 2104, 2110, 2117, 2161,
            2236, 2248, 2276, 2296, 2308, 2386, 2392, 2460, 2491
        ];
        for (uint256 i; i < cases.length; ++i) {
            _replay(1, cases[i]);
        }
        assertEq(repairs, 42);
        assertEq(newCases, 3);
    }

    function test_resumedSweep2() public {
        // forgefmt: disable-next-item
        uint16[48] memory cases = [
            uint16(11), 21, 43, 53, 60, 228, 240, 278, 374, 453,
            487, 498, 536, 539, 562, 649, 698, 807, 877, 886,
            932, 970, 1052, 1098, 1158, 1170, 1192, 1199, 1262, 1342,
            1390, 1480, 1506, 1576, 1613, 1736, 1746, 1790, 1910, 2020,
            2105, 2230, 2293, 2305, 2374, 2378, 2457, 2481
        ];
        for (uint256 i; i < cases.length; ++i) {
            _replay(2, cases[i]);
        }
        assertEq(repairs, 45);
        assertEq(newCases, 5);
    }

    function test_resumedSweep3() public {
        // forgefmt: disable-next-item
        uint16[58] memory cases = [
            uint16(96), 206, 270, 274, 366, 383, 514, 524, 547, 550,
            582, 593, 620, 668, 693, 728, 775, 804, 816, 848,
            1012, 1121, 1132, 1135, 1138, 1147, 1214, 1218, 1294, 1318,
            1333, 1350, 1361, 1370, 1373, 1555, 1576, 1588, 1591, 1608,
            1618, 1621, 1868, 1875, 1879, 1880, 1933, 1953, 1993, 2009,
            2012, 2038, 2151, 2243, 2324, 2341, 2360, 2449
        ];
        for (uint256 i; i < cases.length; ++i) {
            _replay(3, cases[i]);
        }
        assertEq(repairs, 51);
        assertEq(newCases, 6);
    }

    function test_clearOnlyAffectedPositions() public pure {
        uint128 done = type(uint128).max;
        uint128 rest = QualitySelection.remaining(done, 2, 8);
        for (uint256 i; i < 128; ++i) {
            bool cleared = (i < 80 || i >= 112) && (i % 16 == 1 || i % 16 == 3);
            assertEq(rest & (1 << i) == 0, cleared);
        }
    }

    function test_threeSilentOfElevenIgnoreCompletedPositions() public view {
        Input memory x = sample(11, 14, false);
        x.p.maxVotingStake = 2;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        x.q.excluded = 7;
        for (uint256 i; i < 3; ++i) {
            x.q.offers[i].eligible = false;
            _silent(x, i, 11);
        }
        (Decision memory d,) =
            engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, 0, 0, 7, 7);
        assertEq(uint8(d.mode), uint8(Mode.EmergencyRepair));
        assertEq(d.classes.silent, 7);
        for (uint256 i; i < 3; ++i) {
            assertEq(d.departures[i], 1);
        }
    }

    function test_refuseVotingLimitBeyondOneActionBudget() public {
        Input memory x = sample(16, 20, false);
        x.p.maxVotingStake = 16;
        vm.expectRevert(InvalidPolicy.selector);
        engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, 0, 0, 0, 0);
    }

    function test_exclusionReasonRequiresExclusion() public pure {
        Input memory x = sample(5, 5, false);
        Seat[] memory next = sample(4, 4, false).old;
        uint8[] memory why = new uint8[](5);
        why[4] = 1;
        Classes memory c;
        assertFalse(Limits.checkProven(x.p, x.old, next, x.old, c, Mode.Routine, why, false, 0, 0));
        assertTrue(Limits.checkProven(x.p, x.old, next, x.old, c, Mode.Routine, why, false, 0, 16));
    }
}
