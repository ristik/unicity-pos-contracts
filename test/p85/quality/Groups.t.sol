// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

/// The rule on groups against the table it replaced, which has a cell for every vote of the budget.
contract GroupsTest is QualityBase {
    /// The former rule: the most surviving votes of a group for every cost up to the budget.
    function byVotes(
        uint256[16] memory prior,
        uint256[16] memory votes,
        uint256 budget,
        uint256 limit
    ) external pure returns (bool) {
        uint256[] memory best = new uint256[](budget + 1);
        for (uint256 i; i < 16; ++i) {
            uint256 cost = prior[i];
            if (cost == 0) continue;
            uint256 value = votes[i] < cost ? votes[i] : cost;
            for (uint256 k = budget; k >= cost; --k) {
                uint256 gain = best[k - cost] + value;
                if (gain > limit) return false;
                if (gain > best[k]) best[k] = gain;
            }
        }
        return true;
    }

    /// With no old votes lost the budget is the fault allowance.
    function rule(
        uint256 n,
        uint256[16] memory prior,
        uint256[16] memory votes,
        uint256 budget,
        uint256 limit
    ) external view returns (bool ok, uint256 gas) {
        Limits.Base memory b;
        b.old = new Seat[](n);
        b.fault = budget;
        Limits.Trial memory t;
        t.n = n;
        t.prior = prior;
        t.votes = votes;
        gas = gasleft();
        ok = Limits.groups(b, t, 0, limit);
        gas -= gasleft();
    }

    function same(
        uint256 n,
        uint256[16] memory prior,
        uint256[16] memory votes,
        uint256 budget,
        uint256 limit
    ) internal view returns (bool ok) {
        (ok,) = this.rule(n, prior, votes, budget, limit);
        assertEq(ok, budget <= limit || this.byVotes(prior, votes, budget, limit));
    }

    uint256 private r;

    function rnd(uint256 k) private returns (uint256) {
        r = uint256(keccak256(abi.encode(r)));
        return r % k;
    }

    /// Committees of 4 to 16 with up to `most` votes each, after a cut, small changes, exits and entrants.
    function sweep(uint256 seed, uint256 most, uint256 rounds) private returns (uint256 refused) {
        r = seed;
        for (uint256 q; q < rounds; ++q) {
            uint256[16] memory prior;
            uint256[16] memory votes;
            uint256 n = 4 + rnd(13);
            uint256 kind = rnd(4);
            uint256 cut = 1 + rnd(most);
            uint256 w;
            uint256 z;
            for (uint256 i; i < n; ++i) {
                uint256 v = kind == 0 ? most : 1 + rnd(kind == 1 ? most : most / 8 + 1);
                if (kind == 3 && i == 0) v = most;
                w += v;
                prior[i] = rnd(12) == 0 ? 0 : v;
                votes[i] = rnd(3) == 0 ? 1 + rnd(most) : v < cut ? v : cut;
                z += votes[i];
            }
            uint256 budget = (w - 1) / 3;
            uint256 limit = (z - 1) / 3;
            if (rnd(3) == 0) limit = budget - rnd(budget / 16 + 2) % (budget + 1);
            if (!same(n, prior, votes, budget, limit)) ++refused;
        }
    }

    function test_sameAsTheTable() public {
        // Both answers have to occur often.
        uint256 refused = sweep(1, 5, 2_000) + sweep(2, 20, 2_000) + sweep(3, 256, 300);
        assertGt(refused, 400);
        assertLt(refused, 3_900);
    }

    function test_sameAsTheTableWithLargeVotes() public {
        sweep(4, 4096, 12);
    }

    function testFuzz_sameAsTheTable(uint256 seed, uint8 most) public {
        sweep(seed, 4 + uint256(most), 40);
    }

    function test_edges() public view {
        uint256[3] memory sizes = [uint256(20), 256, 4096];
        for (uint256 s; s < 3; ++s) {
            uint256 v = sizes[s];
            uint256[16] memory prior;
            uint256[16] memory votes;
            for (uint256 i; i < 16; ++i) {
                prior[i] = votes[i] = v;
            }
            uint256 f = (16 * v - 1) / 3;
            // Sixteen equal seats: five of them are the largest group.
            assertTrue(same(16, prior, votes, f, 5 * v));
            assertFalse(same(16, prior, votes, f, 5 * v - 1));
            // Budget one above the limit, met exactly and missed by one.
            assertFalse(same(16, prior, votes, 5 * v, 5 * v - 1));
            assertTrue(same(16, prior, votes, 5 * v - 1, 5 * v - 2));
            // Lowered to half by a new limit.
            for (uint256 i; i < 16; ++i) {
                votes[i] = v / 2;
            }
            assertTrue(same(16, prior, votes, f, (8 * v - 1) / 3));
            // One seat keeps its votes and the others lose theirs.
            for (uint256 i = 1; i < 16; ++i) {
                votes[i] = 1;
            }
            votes[0] = v;
            assertFalse(same(16, prior, votes, f, v + 3));
            assertTrue(same(16, prior, votes, f, v + 4));
            // Alone above the budget, it is in no group.
            prior[0] = f + 1;
            assertTrue(same(16, prior, votes, f, 5));
            // Nobody has old votes.
            delete prior;
            assertTrue(same(16, prior, votes, f, 0));
        }
    }

    /// Sixteen members of which no group is dropped: every list has its full length.
    function test_gasWithoutAnyShortcut() public {
        uint256[16] memory prior;
        uint256[16] memory votes;
        uint256 budget;
        for (uint256 i; i < 16; ++i) {
            // Sums of seven differ within each half.
            prior[i] = 3 * (1 << (i / 2)) + 1;
            votes[i] = prior[i] - 1;
            budget += prior[i];
        }
        (bool ok, uint256 gas) = this.rule(16, prior, votes, budget, budget - 16);
        assertTrue(ok);
        emit log_named_uint("gas without any shortcut", gas);
        assertLt(gas, 200_000);
    }

    function test_gas() public {
        uint256[3] memory sizes = [uint256(20), 256, 4096];
        for (uint256 s; s < 3; ++s) {
            uint256 most;
            for (uint256 q; q < 300; ++q) {
                uint256[16] memory prior;
                uint256[16] memory votes;
                uint256 w;
                for (uint256 i; i < 16; ++i) {
                    prior[i] = sizes[s] / 2 + 1 + rnd(sizes[s] / 2);
                    votes[i] = prior[i] - rnd(prior[i] / 4 + 1);
                    w += prior[i];
                }
                uint256 f = (w - 1) / 3;
                (bool ok, uint256 gas) = this.rule(16, prior, votes, f, f - 1);
                if (ok && gas > most) most = gas;
            }
            emit log_named_uint(
                string.concat("most gas, votes up to ", vm.toString(sizes[s])), most
            );
            assertLt(most, 140_000);
        }
    }
}
