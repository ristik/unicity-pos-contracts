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
            // Only a sitting member may be below the minimum, and it never gains votes.
            if (o.principal < x.p.minBond) {
                assertLt(j, x.old.length);
                assertLe(pick.weight, x.old[j].weight);
            }
            Seat memory seat = next[i];
            seat.id = o.id;
            seat.generation = o.generation;
            seat.principal = o.principal;
            seat.weight = pick.weight;
            seat.rawWeight = pick.rawWeight;
            if (j < x.old.length && d.departures[j] == uint8(Departure.AuthorizedRebinding)) {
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

    function _compare(Case memory c) private view returns (Decision memory d, bool paged) {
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
            // A reservation closes the election. Its next sweep starts
            // from the installed committee, with fresh evidence.
            if (d.resume == 0 || d.reason == Reason.Reserved) {
                if (d.resume == 0 && x.q.underbonded == 0) {
                    assertEq(uint8(d.reason), uint8(single.reason), "reason");
                    assertEq(abi.encode(d.primary), abi.encode(single.primary), "primary");
                    assertEq(abi.encode(d.departures), abi.encode(single.departures), "departures");
                }
                return (d, paged);
            }
            paged = true;
            assertGt(d.resume, done);
            done = d.resume;
        }
        revert("unfinished sweep");
    }

    function test_unmeasuredDepartureCannotUsePoorServiceAllowance() public pure {
        Case memory c = _committee(7, 8);
        Input memory x = c.x;
        _weight(x, 0, 15);
        for (uint256 i = 1; i < 8; ++i) {
            _weight(x, i, 10);
        }
        Seat[] memory next = new Seat[](7);
        for (uint256 i; i < 6; ++i) {
            next[i] = x.old[i + 1];
        }
        next[6].id = 8;
        next[6].generation = 1;
        next[6].principal = x.q.offers[7].principal;
        next[6].weight = next[6].rawWeight = 10;
        uint8[] memory why = new uint8[](7);
        Classes memory classes;
        classes.healthy = 124;
        classes.unmeasured = 1;
        classes.poor = classes.poorEvm = 2;
        why[0] = uint8(Departure.VoluntaryExit);
        assertFalse(
            Limits.checkProven(x.p, x.old, next, x.old, classes, Mode.Routine, why, true, 0, 0)
        );
        why[0] = uint8(Departure.GovernanceRemoval);
        assertFalse(
            Limits.checkProven(x.p, x.old, next, x.old, classes, Mode.Routine, why, true, 0, 0)
        );
        classes.unmeasured = 0;
        classes.poor = classes.poorEvm = 3;
        assertTrue(
            Limits.checkProven(x.p, x.old, next, x.old, classes, Mode.Routine, why, true, 0, 0)
        );
    }

    function test_rebindingCannotUsePoorServiceAllowance() public pure {
        Case memory c = _committee(7, 7);
        Input memory x = c.x;
        Seat[] memory next = new Seat[](7);
        for (uint256 i; i < 7; ++i) {
            _weight(x, i, i < 2 ? 12 : 10);
            next[i] = x.old[i];
        }
        Classes memory classes;
        classes.healthy = 124;
        classes.poor = classes.poorEvm = 3;
        uint8[] memory why = new uint8[](7);
        assertTrue(
            Limits.checkProven(x.p, x.old, next, x.old, classes, Mode.Routine, why, true, 0, 0)
        );
        next[0] = abi.decode(abi.encode(x.old[0]), (Seat));
        next[0].rootKeyHash = bytes32("new");
        why[0] = uint8(Departure.AuthorizedRebinding);
        assertFalse(
            Limits.checkProven(x.p, x.old, next, x.old, classes, Mode.Routine, why, true, 0, 0)
        );
    }

    function test_nonVotingNewcomerLeavesBeforeNextVotingMember() public view {
        uint64[11] memory ids;
        for (uint64 i; i < 11; ++i) {
            ids[i] = i + 1;
        }
        for (uint64 round; round < 3; ++round) {
            Case memory c = _committee(10, 11);
            for (uint256 i; i < 11; ++i) {
                _weight(c.x, i, 10);
                c.x.q.offers[i].id = ids[i];
                if (i < 10) c.x.old[i].id = ids[i];
            }
            c.x.e.rows[0].evmSuccesses = c.x.e.rows[1].evmSuccesses = 0;
            if (round == 0) {
                c.x.e.rows[2].evmSuccesses = 0;
            } else {
                // The newcomer missed votes and has too few EVM turns for silence.
                c.x.e.rows[9] = QualityRow(0, 0, 1, 0, 1, 0, 0, 0, 3, 0);
                c.x.e.collectorWeight -= 10;
            }
            (Decision memory d,) = _compare(c);
            assertEq(d.classes.silent, 0);
            assertEq(d.classes.poorVotes, round == 0 ? 0 : 512);
            assertEq(d.departures[round == 0 ? 0 : 9], uint8(Departure.PoorService));
            assertEq(d.primary.length, 10);
            for (uint256 i; i < 10; ++i) {
                ids[i] = c.x.q.offers[d.primary[i].offerIndex].id;
            }
            assertEq(ids[0], 2);
            assertEq(ids[1], 3);
            ids[10]++;
        }
    }

    function test_reducedAwardCannotLowerTheReserve() public view {
        string memory raw = vm.readFile("test/p85/fixtures/lost-members.json");
        uint256[][] memory rows = abi.decode(vm.parseJson(raw, ".reducedAwards"), (uint256[][]));
        for (uint256 i; i < rows.length; ++i) {
            Case memory c = _committee(7, 8);
            Seat[] memory next = new Seat[](7);
            for (uint256 j; j < 7; ++j) {
                _weight(c.x, j, uint64(rows[i][j]));
                if (j != 0) next[j - 1] = c.x.old[j];
            }
            next[6].id = 8;
            next[6].generation = 1;
            next[6].principal = rows[i][7] * 1 ether;
            next[6].weight = next[6].rawWeight = 10;
            Classes memory classes;
            classes.healthy = 124;
            classes.poor = classes.poorEvm = 3;
            uint8[] memory why = new uint8[](7);
            why[0] = uint8(Departure.PoorService);
            assertEq(
                Limits.checkProven(
                    c.x.p, c.x.old, next, c.x.old, classes, Mode.Routine, why, true, 0, 0
                ),
                rows[i][8] == 1
            );
        }
    }

    function test_sharedSingleReplacements() public view {
        string memory raw = vm.readFile("test/p85/fixtures/lost-members.json");
        uint256[][] memory rows = abi.decode(vm.parseJson(raw, ".replacements"), (uint256[][]));
        for (uint256 i; i < rows.length; ++i) {
            _replacePoorMember(rows[i]);
        }
    }

    // Size, votes, poor members, heavy last seat, award, accepted.
    function _replacePoorMember(uint256[] memory row) private view {
        uint256 n = row[0];
        uint256 poor = row[2];
        Case memory c;
        if (row[1] == 1) {
            c.x = sample(n, n + 1, false);
        } else {
            c = _committee(n, n + 1);
        }
        for (uint256 i; i <= n; ++i) {
            if (row[1] == 10) _weight(c.x, i, row[3] != 0 && i == n - 1 ? 20 : 10);
            if (i < poor) c.x.e.rows[i].evmSuccesses = 0;
        }
        // Pin the proposed award, independently of the selector's search
        // for smaller awards on a bid that does not fit.
        Seat[] memory next = new Seat[](n);
        for (uint256 i; i < n - 1; ++i) {
            next[i] = c.x.old[i + 1];
        }
        next[n - 1].id = uint64(n + 1);
        next[n - 1].generation = 1;
        next[n - 1].principal = row[4] * c.x.p.bondUnit;
        next[n - 1].weight = next[n - 1].rawWeight = uint64(row[4]);
        Classes memory classes;
        classes.poor = classes.poorEvm = uint16((1 << poor) - 1);
        classes.healthy = uint16((1 << n) - 1) ^ classes.poor;
        uint8[] memory why = new uint8[](n);
        why[0] = uint8(Departure.PoorService);
        assertEq(
            Limits.checkProven(
                c.x.p, c.x.old, next, c.x.old, classes, Mode.Routine, why, true, 0, 0
            ),
            row[5] == 1
        );
        if (row[5] == 0) return;
        (Decision memory d,) = _compare(c);
        assertEq(uint8(d.reason), uint8(Reason.Reserved));
        assertEq(d.departures[0], uint8(Departure.PoorService));
        assertEq(d.primary.length, n);
        assertEq(d.primary[n - 1].offerIndex, n);
        assertEq(d.primary[n - 1].weight, row[4]);
        for (uint256 i = 1; i < n; ++i) {
            assertEq(d.departures[i], 0);
        }
        c.x.e.rows[poor].evmTurns = c.x.e.rows[poor].evmSuccesses = 0;
        (d,) = _compare(c);
        assertEq(d.primary.length, 0);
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
        (Decision memory d,) = _compare(c);
        assertEq(d.departures[0], 0);
    }

    function test_proofDistinguishesEqualExcludedMembers() public view {
        Case memory c = _committee(7, 8);
        for (uint256 i; i < 8; ++i) {
            _weight(c.x, i, i < 6 ? 20 : 10);
        }
        c.x.q.excluded = 3;
        c.x.e.rows[0].evmSuccesses = c.x.e.rows[1].evmSuccesses = 0;
        // Only proof deducts the outgoing 20 votes from the group budget.
        // Otherwise two continuing 20-vote seats exceed the new limit of 39.
        c.proof = 2;
        (Decision memory d,) = _compare(c);
        assertEq(d.departures[0], 0);
        assertEq(d.departures[1], uint8(Departure.EvidenceExclusion));
        assertEq(d.primary[6].offerIndex, 7);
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
        (Decision memory d,) = _compare(c);
        assertEq(d.departures[5], uint8(Departure.EvidenceExclusion));
    }

    function _case(uint256 seed, uint8 size, uint8 count) private pure returns (Case memory c) {
        uint256 n = 5 + size % 12;
        c = _committee(n, n + count % (21 - n));
        Input memory x = c.x;
        uint256 total = 0;
        for (uint256 i; i < x.q.offers.length; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            uint64 votes = uint64(10 + r % (n == 5 ? 4 : n == 6 ? 7 : 11));
            _weight(x, i, votes);
            if (i >= n) {
                if ((r >> 32) % 100 < 2) x.q.offers[i].principal = 99 ether;
                continue;
            }
            total += votes;
            // At most sixteen incumbents.
            // forge-lint: disable-next-line(unsafe-typecast)
            uint16 bit = uint16(1 << i);
            if (r & 16 != 0) c.marks |= uint160(bit) << 128;
            if (r & 32 != 0) c.marks |= uint160(bit) << 144;
            if ((r >> 8) % 100 < 20) x.q.offers[i].exitPending = true;
            // The governed custody blocks penalty debits while a seat
            // is installed or reserved. Maturity requires no references.
            // The minimum is fixed, so short incumbents are tested separately.
            if ((r >> 16) % 100 < 8) {
                x.q.excluded |= bit;
                if (r & 64 != 0) c.proof |= bit;
            } else if ((r >> 24) % 100 < 17 && !x.q.offers[i].exitPending && x.q.offers[i].eligible)
            {
                c.keys |= bit;
                x.q.offers[i].bindingRef = bytes32(r);
            }
            uint256 service = (r >> 40) % 100;
            if (service < 10) x.e.rows[i].evmSuccesses = 0;
            else if (service < 18) x.e.rows[i].evmTurns = x.e.rows[i].evmSuccesses = 2;
        }
        for (uint256 i; i < n; ++i) {
            if (
                uint256(keccak256(abi.encode(seed, i, n))) % 100 < 10
                    && 3 * (total - x.e.collectorWeight + x.old[i].weight) < total
            ) {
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
    }

    function testFuzz_syntheticShortBond(uint256 seed, uint8 size, uint8 count) public view {
        Case memory c = _case(seed, size, count);
        uint256 i = seed % c.x.old.length;
        c.x.q.underbonded = uint16(1 << i);
        c.x.q.offers[i].principal = 99 ether;
        c.x.q.offers[i].eligible = false;
        // A mandatory departure can consume its page before a later trial.
        // Every reservation must pass the roster check and the sweep must end.
        _compare(c);
    }

    function test_shortApplicantIsSkipped() public view {
        Case memory c = _committee(7, 9);
        for (uint256 i; i < 9; ++i) {
            _weight(c.x, i, 10);
        }
        c.x.q.offers[7].principal = 99 ether;
        (Decision memory d,) = _compare(c);
        assertEq(d.primary.length, 8);
        assertEq(d.primary[7].offerIndex, 8);
    }

    function testFuzz_selection(uint256 seed, uint8 size, uint8 count) public view {
        _compare(_case(seed, size, count));
    }

    function sampleCase(uint256 i) external view returns (bool reserved, bool paged) {
        uint256 seed = uint256(keccak256(abi.encode(i)));
        Decision memory d;
        (d, paged) = _compare(_case(seed, uint8(seed >> 8), uint8(seed >> 16)));
        reserved = d.reason == Reason.Reserved;
    }

    function test_selectionCoverage() public {
        uint256 reserved = 0;
        uint256 pages = 0;
        for (uint256 i; i < 256; ++i) {
            (bool accepted, bool paged) = this.sampleCase(i);
            if (accepted) ++reserved;
            if (paged) ++pages;
        }
        emit log_named_uint("reservations", reserved);
        emit log_named_uint("multi-page cases", pages);
        assertGe(reserved, 50);
        assertGe(pages, 12);
    }

    function testFuzz_serviceDeparture(uint256 seed, bool silent) public pure {
        uint256 n = 7 + seed % 8;
        Case memory c = _committee(n, n + 1);
        uint256 member = (seed >> 8) % n;
        for (uint256 i; i <= n; ++i) {
            _weight(c.x, i, i == member ? 20 : 10);
        }
        c.x.e.rows[member].evmSuccesses = 0;
        if (silent) {
            _silent(c.x, member);
            c.marks = uint160(1 << (128 + member));
        }
        // Add other service measurements independently of the request.
        for (uint256 i; i < n; ++i) {
            if (i != member && (seed >> (16 + i)) & 1 != 0) c.x.e.rows[i].evmSuccesses = 0;
        }
        Decision memory original = _single(c, false);
        c.x.q.offers[member].exitPending = true;
        c.marks |= uint160(1 << (144 + member));
        Decision memory leaving = _single(c, false);
        c.x.q.offers[member].exitPending = false;
        c.x.q.removals = new ChangeRef[](1);
        c.x.q.removals[0] = ChangeRef(1, uint64(member + 1), 1, 1, bytes32("remove"));
        Decision memory scheduled = _single(c, false);
        if (original.reason == Reason.Reserved) {
            assertEq(uint8(leaving.reason), uint8(Reason.Reserved));
            assertEq(uint8(scheduled.reason), uint8(Reason.Reserved));
        }
    }
}
