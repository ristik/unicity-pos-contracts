// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

/// Every sweep ends, with at most 32 trials and the final check in a page, for every permitted pair of values.
contract StakeRangeTest is QualityBase {
    uint256 private r;
    uint256 private most;
    uint256 private pages;
    uint256 private high;
    uint256 private cases;
    uint256 private refused;

    function rnd(uint256 k) private returns (uint256) {
        r = uint256(keccak256(abi.encode(r)));
        return r % k;
    }

    function _make(uint256 n, uint256 count, uint256 m, uint256 l, uint256 kind)
        private
        returns (Input memory x)
    {
        x = sample(n, count, false);
        x.p.bondUnit = 10 ether;
        x.p.minBond = uint128(m * 10 ether);
        x.p.maxVotingStake = uint128(l * 10 ether);
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        // Installed weights that the quarter cap leaves alone.
        uint256 top = n < 7 ? m : l;
        uint256 total = 0;
        for (uint256 i; i < n; ++i) {
            uint256 v = kind == 0 ? m : m + rnd(top - m + 1);
            // Some were installed under a lower minimum or a higher limit.
            if (kind == 3 && n >= 7 && rnd(4) == 0) {
                uint256 above = 2 * l < Service.MAX_SEAT_VOTES ? 2 * l : Service.MAX_SEAT_VOTES;
                v = rnd(2) == 0 ? 10 : l + rnd(above - l + 1);
            }
            x.old[i].rawWeight = x.old[i].weight = uint64(v);
            total += v;
        }
        for (uint256 i; i < n; ++i) {
            if (4 * uint256(x.old[i].weight) > total) return _make(n, count, m, l, kind);
        }
        x.e.collectorWeight = uint64(total);
        for (uint256 i; i < n; ++i) {
            uint256 v = x.old[i].rawWeight;
            uint256 have = v < m || rnd(4) == 0 ? v : v > l ? v : l;
            x.old[i].principal = x.q.offers[i].principal = have * 10 ether;
            if (have < m) {
                x.q.underbonded |= uint16(1 << i);
                x.q.offers[i].eligible = false;
            }
            if (kind >= 2 && rnd(3) == 0) {
                x.q.offers[i].exitPending = true;
                x.q.offers[i].exitAt = Position(1, uint32(i));
            }
            if (kind >= 2 && rnd(6) == 0) x.q.excluded |= uint16(1 << i);
            if (rnd(kind == 0 ? 20 : 5) == 0) {
                x.e.rows[i].evmTurns = x.e.rows[i].evmSuccesses = 0;
            }
        }
        for (uint256 i = n; i < count; ++i) {
            x.q.offers[i].principal = (m + rnd(l - m + 2)) * 10 ether + rnd(2) * 1 ether;
        }
        x.q.removals = new ChangeRef[](kind >= 2 ? 2 : 0);
        for (uint64 i; i < x.q.removals.length; ++i) {
            x.q.removals[i] = ChangeRef(i + 1, uint64(1 + rnd(n)), 1, 1, bytes32("remove"));
        }
    }

    function sweep(uint256 n, uint256 count, uint256 m, uint256 l, uint256 kind) external {
        _sweep(_make(n, count, m, l, kind));
    }

    function _sweep(Input memory x) private {
        uint256 excluded = 0;
        for (uint256 i; i < x.old.length; ++i) {
            if (x.q.excluded & (1 << i) != 0) excluded += x.old[i].weight;
        }
        if (3 * excluded >= x.e.collectorWeight) x.q.excluded = 0;
        // In two of three cases two members have a new key staged, for the whole sweep.
        uint16 staged = 0;
        if (rnd(3) != 0) {
            uint256 first = rnd(x.old.length);
            uint256 second = (first + 1 + rnd(x.old.length - 1)) % x.old.length;
            staged = uint16((1 << first) | (1 << second));
            x.q.offers[first].bindingRef = bytes32("first key");
            x.q.offers[second].bindingRef = bytes32("second key");
        }
        uint160 done = 0;
        for (uint256 page = 1;; ++page) {
            vm.cool(address(engine));
            uint256 g = gasleft();
            (Decision memory d, uint256 trials) = engine.select(
                x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, staged, staged, x.q.excluded, done
            );
            g -= gasleft();
            if (g > high) high = g;
            if (trials > most) most = trials;
            if (page > pages) pages = page;
            require(trials <= 33, "trials");
            _checked(x, d);
            if (d.mode == Mode.Hold || uint128(d.resume) == 0) break;
            // Without new marks a sweep never repeats.
            require(d.resume != done, "stuck");
            require(page <= 80, "endless");
            done = d.resume;
        }
        ++cases;
    }

    function _checked(Input memory x, Decision memory d) private pure {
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
                require(o.principal >= x.p.minBond, "below minimum");
                require(uint256(pick.rawWeight) * x.p.bondUnit <= x.p.maxVotingStake, "above limit");
            } else if (d.departures[pick.offerIndex] == uint8(Departure.AuthorizedRebinding)) {
                next[i].rootKeyHash = o.bindingRef;
            }
        }
        require(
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
            ),
            "refused by the checker"
        );
    }

    function _pair(uint256 n, uint256 m, uint256 l) private {
        for (uint256 kind; kind < 4; ++kind) {
            r = uint256(keccak256(abi.encode(n, m, l, kind)));
            for (uint256 k; k < 2; ++k) {
                // A call of its own frees the memory.
                r = uint256(keccak256(abi.encode(r)));
                try this.sweep(n, k == 0 ? n : 20, m, l, kind) {}
                catch Error(string memory why) {
                    emit log_named_string(
                        string.concat(
                            vm.toString(n),
                            " seats, minimum ",
                            vm.toString(m),
                            ", limit ",
                            vm.toString(l),
                            ", kind ",
                            vm.toString(kind)
                        ),
                        why
                    );
                    ++refused;
                }
            }
        }
    }

    /// Limits of one to four times the minimum.
    function _near(uint256 n) private {
        uint256[6] memory minima = [uint256(10), 20, 30, 40, 256, 1024];
        for (uint256 i; i < 6; ++i) {
            for (uint256 q = 4; q <= 16; ++q) {
                _pair(n, minima[i], minima[i] * q / 4);
            }
        }
        _report(n);
    }

    /// Limits far above the minimum, up to the highest.
    function _distant(uint256 n) private {
        for (uint256 l = 128; l <= Service.MAX_SEAT_VOTES; l *= 2) {
            _pair(n, 10, l);
            _pair(n, 100, l);
            _pair(n, 10, l - 1);
            _pair(n, 100, l - 1);
        }
        _report(n);
    }

    function _report(uint256 n) private {
        emit log_named_uint("seats", n);
        emit log_named_uint("cases", cases);
        emit log_named_uint("most trials in a page, final check included", most);
        emit log_named_uint("most pages in a sweep", pages);
        emit log_named_uint("highest cold gas", high);
        assertEq(refused, 0);
    }

    function test_seats4() public {
        _near(4);
        _distant(4);
    }

    function test_seats5() public {
        _near(5);
        _distant(5);
    }

    function test_seats7() public {
        _near(7);
        _distant(7);
    }

    function test_seats10() public {
        _near(10);
        _distant(10);
    }

    function test_seats13() public {
        _near(13);
    }

    function test_seats13Distant() public {
        _distant(13);
    }

    function test_seats16() public {
        _near(16);
    }

    function test_seats16Distant() public {
        _distant(16);
    }
}
