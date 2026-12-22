// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import "./QualityBase.sol";

/// @dev The stream is emitted by script/quality-crosscheck.py exclusively from
/// the pinned Python implementation. It is not a network encoding.
contract QualityDifferentialTest is QualityBase {
    struct Cursor {
        bytes data;
        uint256 offset;
    }

    function _read(Cursor memory c, uint256 size) private pure returns (uint256 value) {
        bytes memory data = c.data;
        uint256 end = c.offset + size;
        require(end <= data.length);
        // Read a word ending exactly offset end. Bytes preceding the field
        // (possibly in the array length) are masked off.
        assembly ("memory-safe") {
            value := and(mload(add(data, end)), sub(shl(mul(size, 8), 1), 1))
        }
        c.offset = end;
    }

    function _inputs(Cursor memory c) private pure returns (Input memory x) {
        uint256 n = _read(c, 1);
        uint256 count = _read(c, 1);
        x = sample(n, count, _read(c, 1) != 0);
        x.p.bondUnit = 100;
        x.p.minBond = 100;
        x.p.maxVotingStake = 200;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        x.q.excluded = uint16(_read(c, 2));
        x.e.samples = uint16(_read(c, 2));
        x.e.collectorWeight = uint64(_read(c, 4));
        for (uint256 i; i < n; ++i) {
            Seat memory a = x.old[i];
            Offer memory o = x.q.offers[i];
            a.principal = _read(c, 8);
            o.principal = a.principal;
            a.rawWeight = uint64(_read(c, 8));
            a.weight = uint64(_read(c, 4));
            o.exitAt.blockNumber = uint64(_read(c, 1));
            o.exitPending = o.exitAt.blockNumber != 0;
            QualityRow memory r = x.e.rows[i];
            r.inclusions = uint16(_read(c, 2));
            r.lowerNum = uint16(_read(c, 2));
            r.lowerDen = uint16(_read(c, 2));
            r.upperNum = uint16(_read(c, 2));
            r.upperDen = uint16(_read(c, 2));
            r.rootTurns = uint8(_read(c, 1));
            r.rootSuccesses = uint8(_read(c, 1));
            r.nextCollectorWeight = uint32(_read(c, 4));
            r.evmTurns = uint8(_read(c, 1));
            r.evmSuccesses = uint8(_read(c, 1));
        }
        for (uint256 i = n; i < count; ++i) {
            Offer memory o = x.q.offers[i];
            o.principal = _read(c, 8);
            o.completeAt.blockNumber = uint64(_read(c, 1));
            o.completeAt.counter = uint32(_read(c, 1));
            o.eligible = _read(c, 1) != 0;
        }
        x.q.removals = new ChangeRef[](_read(c, 1));
        for (uint64 i; i < x.q.removals.length; ++i) {
            x.q.removals[i] = ChangeRef(i + 1, uint64(_read(c, 1)), 1 + i / 2, 1, bytes32("remove"));
        }
    }

    function replay(bytes memory one) external view {
        Cursor memory cursor = Cursor(one, 0);
        Input memory x = _inputs(cursor);
        Decision memory d = choose(x);
        assertEq(uint8(d.mode), _read(cursor, 1), "mode");
        Classes memory c = d.classes;
        assertEq(c.healthy, _read(cursor, 2), "H");
        assertEq(c.poor, _read(cursor, 2), "P");
        assertEq(c.unmeasured, _read(cursor, 2), "N");
        assertEq(c.silent, _read(cursor, 2), "D");
        for (uint256 i; i < x.old.length; ++i) {
            uint256 duties = ((uint256(c.poorVotes) >> i) & 1) + ((uint256(c.poorRoot) >> i) & 1)
                + ((uint256(c.poorEvm) >> i) & 1);
            assertEq(duties, _read(cursor, 1), "poor duties");
            assertEq(d.departures[i], _read(cursor, 1), "reason");
        }
        assertEq(d.primary.length, _read(cursor, 1), "roster size");
        Seat[] memory next = new Seat[](d.primary.length);
        for (uint256 i; i < d.primary.length; ++i) {
            Pick memory a = d.primary[i];
            Offer memory o = x.q.offers[a.offerIndex];
            assertEq(o.id, _read(cursor, 1), "identity");
            assertEq(a.rawWeight, _read(cursor, 8), "backing");
            assertEq(a.weight, _read(cursor, 4), "votes");
            next[i].id = o.id;
            next[i].principal = o.principal;
            next[i].generation = o.generation;
            next[i].weight = a.weight;
            next[i].rawWeight = a.rawWeight;
        }
        assertEq(cursor.offset, one.length);
        if (next.length != 0) {
            assertTrue(
                Limits.checkProven(
                    x.p,
                    x.old,
                    next,
                    x.old,
                    c,
                    d.mode,
                    d.departures,
                    true,
                    x.q.excluded,
                    x.q.excluded
                ),
                "exact return"
            );
        }
    }

    function test_reference() public {
        bytes memory all = vm.readFileBinary("test/p85/fixtures/quality-crosscheck.bin");
        this.stream(all);
    }

    function stream(bytes calldata all) external {
        uint256 offset;
        for (uint256 i; i < 312; ++i) {
            uint256 size = uint16(bytes2(all[offset:offset + 2]));
            offset += 2;
            try this.replay(all[offset:offset + size]) {}
            catch (bytes memory err) {
                emit log_named_uint("case", i);
                assembly ("memory-safe") { revert(add(err, 32), mload(err)) }
            }
            offset += size;
        }
        assertEq(offset, all.length);
    }
}
