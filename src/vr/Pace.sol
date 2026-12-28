// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

/// @notice The timing values that a governed change can replace, in whole milliseconds: the length of a root round, its early end while a shard
/// request waits, the EVM block interval and the T2 timeout of the EVM shard.
struct Timing {
    uint64 rootRound;
    uint64 earlyEnd;
    uint64 blockInterval;
    uint64 t2;
}

/// @title Pace
/// @notice The relations between the timing values. The roots judge a change by the same relations (bft-core
/// core/network/protocol/certification/pace_rules.go); both read the vectors in test/vr/fixtures/pace.json. A function returns the number of the
/// first relation that does not hold, or 0. It never reverts.
library Pace {
    uint8 internal constant HOLDS = 0;
    /// @dev 100 ms <= early end <= root round, and two root rounds are shorter than the vote timeout of 3 s.
    uint8 internal constant ROUND = 1;
    /// @dev The block interval is a positive number of whole seconds, because EVM block times are.
    uint8 internal constant INTERVAL = 2;
    /// @dev A request signed after the block interval reaches the roots before T2.
    uint8 internal constant SIGNING = 3;
    /// @dev A follower gives up on a silent leader before T2.
    uint8 internal constant FOLLOWER = 4;
    /// @dev The Prepare window of three block intervals has at most 120 root rounds.
    uint8 internal constant WINDOW = 5;
    // 6 is a check of other shards, made by the roots alone.
    /// @dev Signing and follower while the roots and the EVM shard are on different sides of a change, and intervals within a factor of three.
    uint8 internal constant STEP = 7;
    /// @dev Every value is below 2^31 ms.
    uint8 internal constant RANGE = 8;

    uint256 private constant LIMIT = 1 << 31;
    uint256 private constant WINDOW_BLOCKS = 3;

    /// @notice Relations 1 to 5, in this order.
    function check(Timing memory t) internal pure returns (uint8) {
        if (
            t.rootRound >= LIMIT || t.earlyEnd >= LIMIT || t.blockInterval >= LIMIT || t.t2 >= LIMIT
        ) {
            return RANGE;
        }
        if (t.earlyEnd < 100 || t.earlyEnd > t.rootRound || 2 * uint256(t.rootRound) >= 3000) {
            return ROUND;
        }
        if (t.blockInterval == 0 || t.blockInterval % 1000 != 0) return INTERVAL;
        if (!_signs(t, t)) return SIGNING;
        if (!_follows(t, t)) return FOLLOWER;
        if (WINDOW_BLOCKS * t.blockInterval > 120 * uint256(t.rootRound)) return WINDOW;
        return HOLDS;
    }

    /// @notice Whether `to` can follow `from` on a running network: relations 1 to 5 for each and relation 7 between them. The rule is the same in
    /// both directions, so the step back is always permitted.
    function checkStep(Timing memory from, Timing memory to) internal pure returns (uint8 broken) {
        broken = check(from);
        if (broken == HOLDS) broken = check(to);
        if (broken == HOLDS && !(_mixes(to, from) && _mixes(from, to))) broken = STEP;
    }

    /// @dev The roots apply `root` while the EVM shard still or already uses `shard`.
    function _mixes(Timing memory root, Timing memory shard) private pure returns (bool) {
        return _signs(root, shard) && _follows(root, shard)
            && shard.blockInterval <= WINDOW_BLOCKS * root.blockInterval;
    }

    /// @dev The interval, 100 ppm for a fast clock, two root rates of two early ends each and a second for delivery, execution and collection.
    function _signs(Timing memory root, Timing memory shard) private pure returns (bool) {
        uint256 interval = shard.blockInterval;
        uint256 margin = (interval + 9999) / 10_000;
        return interval + margin + 4 * uint256(root.earlyEnd) + 1000 <= root.t2;
    }

    /// @dev The interval, the wait for a silent leader and one root rate. The wait is half of the shard's T2 within 200 ms and 5 s. A node halves a
    /// T2 with an odd number of milliseconds exactly, so the half is rounded up here.
    function _follows(Timing memory root, Timing memory shard) private pure returns (bool) {
        uint256 wait = (uint256(shard.t2) + 1) / 2;
        if (wait < 200) wait = 200;
        if (wait > 5000) wait = 5000;
        return uint256(shard.blockInterval) + wait + 2 * uint256(root.earlyEnd) <= root.t2;
    }
}
