// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

contract SelectionPropertyTest is QualityBase {
    struct Case {
        Input x;
        uint16 keys;
        uint16 proof;
        uint160 marks;
    }

    function _committee(uint256 n, uint256 count) private pure returns (Case memory c) {
        Input memory x = sample(n, count, false);
        x.p.bondUnit = 10 ether;
        x.p.minBond = 100 ether;
        x.p.maxVotingStake = 200 ether;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        x.e.collectorWeight = 0;
        c.x = x;
    }

    function _weight(Input memory x, uint256 i, uint64 votes) private pure {
        x.q.offers[i].principal = uint128(votes) * 10 ether;
        if (i < x.old.length) {
            x.old[i].principal = x.q.offers[i].principal;
            x.old[i].weight = x.old[i].rawWeight = votes;
            x.e.collectorWeight += votes;
        }
    }

    function _silent(Input memory x, uint256 i) private pure {
        x.e.rows[i] = QualityRow(0, 0, 1, 0, 1, 0, 0, 0, 6, 0);
        x.e.collectorWeight -= x.old[i].weight;
    }

    function _check(Case memory c, Decision memory d) private pure {
        if (d.reason != Reason.Reserved) {
            assertEq(d.primary.length, 0);
            return;
        }
        Input memory x = c.x;
        Seat[] memory next = new Seat[](d.primary.length);
        for (uint256 i; i < next.length; ++i) {
            Pick memory pick = d.primary[i];
            uint256 j = pick.offerIndex;
            Offer memory o = x.q.offers[j];
            Seat memory seat = next[i];
            seat.id = o.id;
            seat.generation = o.generation;
            seat.principal = o.principal;
            seat.weight = pick.weight;
            seat.rawWeight = pick.rawWeight;
            if (j < x.old.length && c.keys & (1 << j) != 0) {
                seat.rootKeyHash = o.bindingRef;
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
                c.proof,
                x.q.excluded
            )
        );
    }

    function _single(Case memory c, bool cache) private pure returns (Decision memory d) {
        Input memory x = c.x;
        QualitySelection.State memory state;
        state.uncached = !cache;
        state.unpaged = true;
        (d,) = QualitySelection.select(
            x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, c.keys, c.keys, c.proof, c.marks, state
        );
        _check(c, d);
    }

    function _compare(Case memory c) private view returns (Decision memory d) {
        Input memory x = c.x;
        Decision memory single = _single(c, false);
        assertEq(abi.encode(_single(c, true)), abi.encode(single));
        uint128 done = 0;
        for (uint256 page; page < 112; ++page) {
            (d,) = engine.select(
                x.p,
                x.old,
                x.q,
                x.gate,
                x.e.origin,
                x.e,
                false,
                c.keys,
                c.keys,
                c.proof,
                c.marks | done
            );
            _check(c, d);
            if (d.resume == 0) {
                assertEq(abi.encode(d), abi.encode(single));
                return d;
            }
            assertGt(d.resume, done);
            done = d.resume;
        }
        revert("unfinished sweep");
    }

    function test_keyChangeKeepsAllowance() public view {
        Case memory c = _committee(7, 7);
        uint64[7] memory weights = [uint64(14), 13, 10, 17, 11, 10, 10];
        for (uint256 i; i < weights.length; ++i) {
            _weight(c.x, i, weights[i]);
        }
        c.x.p.minSeats = 7;
        c.x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), c.x.p));
        _silent(c.x, 0);
        c.keys = 1;
        c.marks = 1 << 128;
        c.x.q.offers[0].bindingRef = bytes32("new");
        assertEq(_compare(c).departures[0], 0);
    }

    function test_serviceClasses() public view {
        Case memory c = _committee(8, 9);
        uint64[9] memory weights = [uint64(10), 10, 10, 20, 10, 20, 16, 10, 12];
        for (uint256 i; i < weights.length; ++i) {
            _weight(c.x, i, weights[i]);
        }
        c.x.q.excluded = c.proof = 40;
        c.x.e.rows[3].evmTurns = c.x.e.rows[3].evmSuccesses = 2;
        c.x.e.rows[5].evmSuccesses = 0;
        assertEq(_compare(c).departures[5], uint8(Departure.EvidenceExclusion));
    }

    function testFuzz_selection(uint256 seed, uint8 size, uint8 count) public view {
        uint256 n = 5 + size % 12;
        Case memory c = _committee(n, n + count % (21 - n));
        Input memory x = c.x;
        uint256 total = 0;
        for (uint256 i; i < x.q.offers.length; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            uint64 votes = uint64(10 + r % (n == 5 ? 4 : n == 6 ? 7 : 11));
            _weight(x, i, votes);
            if (i >= n) continue;
            total += votes;
            // At most sixteen incumbents.
            // forge-lint: disable-next-line(unsafe-typecast)
            uint16 bit = uint16(1 << i);
            if (r & 16 != 0) c.marks |= uint160(bit) << 128;
            if (r & 32 != 0) c.marks |= uint160(bit) << 144;
            if (r & 64 != 0) x.q.offers[i].exitPending = true;
            if (r & 128 != 0) {
                x.q.excluded |= bit;
                if (r & 256 != 0) c.proof |= bit;
            } else if (r & 512 != 0) {
                c.keys |= bit;
                x.q.offers[i].bindingRef = bytes32(r);
            }
            if (r & 1024 != 0) x.q.underbonded |= bit;
            if (r & 2048 != 0) x.e.rows[i].evmSuccesses = 0;
            else if (r & 4096 != 0) x.e.rows[i].evmTurns = x.e.rows[i].evmSuccesses = 2;
        }
        for (uint256 i; i < n; ++i) {
            if (seed & (1 << i) != 0 && 3 * (total - x.e.collectorWeight + x.old[i].weight) < total)
            {
                _silent(x, i);
            }
        }
        x.q.removals = new ChangeRef[](seed % 5);
        for (uint256 i; i < x.q.removals.length; ++i) {
            // Four changes, each naming one of at most sixteen incumbents.
            // forge-lint: disable-next-line(unsafe-typecast)
            x.q.removals[i] =
                ChangeRef(uint64(i + 1), uint64(1 + (seed >> (16 + i * 4)) % n), 1, 1, bytes32(i));
        }
        _compare(c);
    }
}
