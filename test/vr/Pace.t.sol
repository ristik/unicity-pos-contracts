// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {Pace, Timing} from "../../src/vr/Pace.sol";
import {FastJson} from "./FastJson.sol";

contract PaceHarness {
    function check(Timing calldata t) external pure returns (uint8) {
        return Pace.check(t);
    }

    function checkStep(Timing calldata from, Timing calldata to) external pure returns (uint8) {
        return Pace.checkStep(from, to);
    }
}

/// @notice The registry's copy of the timing relations against the vectors of bft-core (testvectors/validator-registry/pace.json).
contract PaceTest is Test, FastJson {
    string internal constant DIR = "/test/vr/fixtures/";
    PaceHarness internal h = new PaceHarness();

    function test_vectors() public {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), DIR, "pace.json"));
        uint256 n = vm.parseJsonStringArray(json, ".vectors[*].op").length;
        _jload(string.concat(vm.projectRoot(), DIR, "pace.json"));
        uint256 checks;
        uint256 steps;
        uint256 shards;
        for (uint256 i = 0; i < n; ++i) {
            string memory path = string.concat(".vectors[", vm.toString(i), "]");
            string memory name = _js(string.concat(path, ".name"));
            string memory op = _js(string.concat(path, ".op"));
            uint256 want = _ju(string.concat(path, ".expect.broken"));
            if (_is(op, "pace.check")) {
                assertEq(h.check(_timing(string.concat(path, ".input"))), want, name);
                ++checks;
            } else if (_is(op, "pace.step")) {
                Timing memory from = _timing(string.concat(path, ".input.from"));
                Timing memory to = _timing(string.concat(path, ".input.to"));
                assertEq(h.checkStep(from, to), want, name);
                ++steps;
            } else {
                assertEq(op, "pace.shard", name); // a check of the roots alone
                ++shards;
            }
        }
        assertEq(checks, 60, "pace.check vector count");
        assertEq(steps, 79, "pace.step vector count");
        assertEq(shards, 15, "pace.shard vector count");
    }

    function test_manifestPinsTheVectors() public view {
        string memory root = string.concat(vm.projectRoot(), DIR);
        bytes32 digest = sha256(vm.readFileBinary(string.concat(root, "pace.json")));
        string memory line = string.concat(vm.toString(digest), "  pace.json");
        // vm.toString(bytes32) is 0x-prefixed; the manifest is bare hex
        assertTrue(
            vm.contains(
                vm.readFile(string.concat(root, "MANIFEST.sha256")), vm.replace(line, "0x", "")
            )
        );
    }

    /// @dev Values near the bounds of the relations, so that a good part of the runs gives two valid sets.
    function _near(uint256 seed) internal pure returns (Timing memory t) {
        t.rootRound = uint64(100 + seed % 1400);
        t.earlyEnd = uint64(100 + (seed >> 32) % (t.rootRound - 99));
        t.blockInterval = uint64(1000 * (1 + (seed >> 64) % 32));
        t.t2 = uint64(t.blockInterval + 1000 + 2 * t.earlyEnd + (seed >> 96) % 10_000);
    }

    /// @dev The way back: a step and its reverse are permitted or refused together, and what is valid can stay.
    function testFuzz_stepIsSymmetric(uint256 a, uint256 b) public view {
        Timing memory from = _near(a);
        Timing memory to = _near(b);
        uint8 there = h.checkStep(from, to);
        uint8 back = h.checkStep(to, from);
        assertEq(there == Pace.HOLDS, back == Pace.HOLDS);
        assertEq(h.checkStep(from, from), h.check(from));
        if (there == Pace.HOLDS) {
            assertEq(h.check(from), Pace.HOLDS);
            assertEq(h.check(to), Pace.HOLDS);
        }
    }

    /// @dev Any input gives an answer.
    function testFuzz_neverReverts(Timing calldata from, Timing calldata to) public view {
        assertLe(h.check(from), Pace.RANGE);
        assertLe(h.checkStep(from, to), Pace.RANGE);
    }

    function _timing(string memory path) internal view returns (Timing memory t) {
        t.rootRound = _value(path, ".rootRound");
        t.earlyEnd = _value(path, ".earlyEnd");
        t.blockInterval = _value(path, ".blockInterval");
        t.t2 = _value(path, ".t2");
    }

    function _value(string memory path, string memory key) internal view returns (uint64) {
        uint256 v = vm.parseUint(_js(string.concat(path, key)));
        assertLe(v, type(uint64).max);
        return uint64(v);
    }

    function _is(string memory a, string memory b) internal pure returns (bool) {
        return keccak256(bytes(a)) == keccak256(bytes(b));
    }
}
