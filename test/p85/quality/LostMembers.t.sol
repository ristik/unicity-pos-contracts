// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

contract LostMembersTest is QualityBase {
    // Each row gives size, one large incumbent, mode, reason, departures from
    // the end, proof, service (0 healthy, 1 silent, 2 poor), first member's raise and expected authorization.
    function test_sharedLostMembers() public view {
        string memory raw = vm.readFile("test/p85/fixtures/lost-members.json");
        uint256[][] memory rows = abi.decode(vm.parseJson(raw, ".rows"), (uint256[][]));
        for (uint256 i; i < rows.length; ++i) {
            assertEq(_check(rows[i]), rows[i][8] == 1, vm.toString(i));
        }
    }

    /// Budget, limit and answer, then the old and the new votes of 16 members. The answers come from a check of all groups.
    function test_sharedGroups() public view {
        string memory raw = vm.readFile("test/p85/fixtures/lost-members.json");
        uint256[][] memory rows = abi.decode(vm.parseJson(raw, ".groups"), (uint256[][]));
        assertGt(rows.length, 0);
        for (uint256 i; i < rows.length; ++i) {
            Limits.Base memory b;
            b.old = new Seat[](16);
            b.fault = rows[i][0];
            Limits.Trial memory t;
            t.n = 16;
            for (uint256 k; k < 16; ++k) {
                t.prior[k] = rows[i][3 + k];
                t.votes[k] = rows[i][19 + k];
            }
            assertEq(Limits.groups(b, t, 0, rows[i][1]), rows[i][2] == 1, vm.toString(i));
        }
    }

    function _check(uint256[] memory row) private pure returns (bool) {
        uint256 n = row[0];
        uint256 size = n - row[4];
        if (size < 4) return false;
        Input memory x = sample(n, n, false);
        Seat[] memory next = new Seat[](size);
        uint8[] memory why = new uint8[](n);
        Classes memory c;
        uint16 excluded;
        for (uint256 i; i < n; ++i) {
            Seat memory seat = x.old[i];
            seat.weight = seat.rawWeight = uint64(i == 0 && row[1] == 1 ? 20 : 10);
            seat.principal = seat.weight;
            uint16 bit = uint16(1 << i);
            if (i < size) {
                next[i] = Seat(
                    seat.id,
                    seat.generation,
                    seat.weight,
                    seat.rawWeight,
                    seat.rootNodeWord,
                    seat.rootKeyHash,
                    seat.evmNodeWord,
                    seat.evmKeyHash,
                    seat.payee,
                    seat.exposureDigest,
                    seat.principal
                );
            } else {
                why[i] = uint8(row[3]);
                if (row[3] == 1) excluded |= bit;
                if (row[5] != 0 || row[3] == 4 || row[6] != 0) {
                    c.poor |= bit;
                    c.poorEvm |= bit;
                }
                if (row[6] == 1) c.silent |= bit;
            }
            if (c.poor & bit == 0) c.healthy |= bit;
        }
        if (row[7] != 0) {
            next[0].principal = 20;
            next[0].weight = next[0].rawWeight = uint64((size - 1) * 10 / 3);
            if (next[0].weight > 20) next[0].weight = next[0].rawWeight = 20;
        }
        return Limits.checkProven(
            x.p,
            x.old,
            next,
            x.old,
            c,
            Mode(row[2]),
            why,
            true,
            row[5] != 0 ? excluded : 0,
            excluded
        );
    }

    function testFuzz_groupProperty(uint64 seed, uint8 count, uint8 lost) public pure {
        uint256 n = 5 + count % 5;
        Input memory x = sample(n, n, false);
        uint256 total;
        uint256 afterTotal;
        Limits.Trial memory t;
        t.n = n - 1;
        for (uint256 i; i < n; ++i) {
            uint256 weight = 10 + (seed >> (i * 6)) % 11;
            x.old[i].weight = uint64(weight);
            total += weight;
            if (i == n - 1) continue;
            t.prior[i] = weight;
            t.votes[i] = weight - ((seed >> (i * 6 + 4)) % 3);
            afterTotal += t.votes[i];
        }
        uint256 f = (total - 1) / 3;
        uint256 nf = (afterTotal - 1) / 3;
        uint256 removed = 1 << (n - 1);
        Limits.Base memory b =
            Limits.base(x.old, x.p, Classes(0, 0, 0, 0, 0, 0, 0), Mode.Routine, true);
        uint256 charge = lost % 2 == 0 ? 0 : x.old[n - 1].weight;
        if (charge != 0) b.lostMask = removed;
        bool allowed = Limits.groups(b, t, removed, nf);
        bool expected = true;
        for (uint256 subset; subset < removed; ++subset) {
            uint256 cost = charge;
            uint256 value;
            for (uint256 i; i < t.n; ++i) {
                if (subset & (1 << i) == 0) continue;
                cost += t.prior[i];
                value += t.votes[i];
            }
            if (cost <= f && value > nf) expected = false;
        }
        assertEq(allowed, expected);
    }
}
