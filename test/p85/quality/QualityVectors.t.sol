// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import "./QualityBase.sol";
import {EvidenceCodec} from "../../../src/p85/quality/EvidenceCodec.sol";

/// @notice The records and decisions that the root node and the execution client check too.
contract QualityVectorsTest is QualityBase {
    string private raw;

    function setUp() public override {
        super.setUp();
        raw = vm.readFile("test/p85/fixtures/quality-vectors.json");
    }

    function _uint(string memory path, string memory key) private view returns (uint256) {
        return vm.parseJsonUint(raw, string.concat(path, key));
    }

    function _scope(string memory path, uint256[] memory weights)
        private
        view
        returns (EvidenceCodec.Scope memory s)
    {
        s.rootEpoch = uint64(_uint(path, ".rootEpoch"));
        s.shardEpoch = uint64(_uint(path, ".shardEpoch"));
        s.observationRound = uint64(_uint(path, ".round"));
        s.assignmentDigest = vm.parseJsonBytes32(raw, string.concat(path, ".digest"));
        s.policy = policy(_uint(path, ".profile") == 2);
        s.seats = new Seat[](weights.length);
        for (uint256 i; i < weights.length; ++i) {
            s.seats[i].id = uint64(i + 1);
            s.seats[i].weight = uint64(weights[i]);
        }
    }

    function read(
        bytes calldata pair,
        bytes32 digest,
        EvidenceCodec.Scope memory previous,
        EvidenceCodec.Scope memory current
    ) external pure returns (QualityEvidence memory e, Classes memory c, Mode mode) {
        e = EvidenceCodec.current(pair, digest, previous, current);
        (c, mode) = Service.classify(current.seats, e, current.policy);
    }

    function test_sharedRecordsAndDecisions() public {
        uint256[4] memory seen; // per mode, then with counted members
        uint256 refused;
        for (uint256 i; vm.keyExistsJson(raw, _case(i)); ++i) {
            string memory path = _case(i);
            string memory id = vm.parseJsonString(raw, string.concat(path, ".id"));
            EvidenceCodec.Scope memory previous = _scope(
                string.concat(path, ".previous"),
                vm.parseJsonUintArray(raw, string.concat(path, ".priorWeights"))
            );
            EvidenceCodec.Scope memory current = _scope(
                string.concat(path, ".current"),
                vm.parseJsonUintArray(raw, string.concat(path, ".weights"))
            );
            bytes memory pair = vm.parseJsonBytes(raw, string.concat(path, ".pair"));
            bytes32 digest = vm.parseJsonBytes32(raw, string.concat(path, ".stat"));
            if (vm.parseJsonBool(raw, string.concat(path, ".refused"))) {
                vm.expectRevert(InvalidEvidence.selector);
                this.read(pair, digest, previous, current);
                ++refused;
                continue;
            }
            (QualityEvidence memory e, Classes memory c, Mode mode) =
                this.read(pair, digest, previous, current);
            assertEq(e.counted, _uint(path, ".counted"), id);
            assertEq(uint256(mode), _uint(path, ".mode"), id);
            assertEq(c.healthy, _uint(path, ".healthy"), id);
            assertEq(c.poor, _uint(path, ".poor"), id);
            assertEq(c.unmeasured, _uint(path, ".unmeasured"), id);
            assertEq(c.silent, _uint(path, ".silent"), id);
            ++seen[uint256(mode)];
            if (e.counted != 0) ++seen[3];
        }
        assertGt(seen[uint256(Mode.Hold)], 0);
        assertGt(seen[uint256(Mode.Routine)], 0);
        assertGt(seen[uint256(Mode.EmergencyRepair)], 0);
        assertEq(seen[3], 5);
        assertEq(refused, 7);
    }

    function _case(uint256 i) private pure returns (string memory) {
        return string.concat(".cases[", vm.toString(i), "]");
    }

    /// With the mask the election goes on, and the classes stay the same.
    function test_countedMembersEndThePause() public {
        Input memory x = sample(4, 5, false);
        for (uint256 i; i < 4; ++i) {
            // Six of eight root turns, so nobody is healthy on root duty.
            x.e.rows[i].rootSuccesses = 6;
            x.e.rows[i].nextCollectorWeight = 1;
        }
        Decision memory d = choose(x);
        assertEq(uint256(d.mode), uint256(Mode.Hold));
        assertEq(uint256(d.reason), uint256(Reason.Hold));
        assertEq(d.primary.length, 0);
        assertEq(d.classes.healthy, 0);
        bytes32 before = d.evidenceDigest;
        x.e.counted = 14;
        d = choose(x);
        assertEq(uint256(d.mode), uint256(Mode.Routine));
        assertEq(d.classes.healthy, 0);
        assertEq(d.classes.poor, 0);
        assertTrue(d.evidenceDigest != before);
        assertGt(d.primary.length, 0);

        // Half of the weight, a member outside the committee, and a mask that nobody needs.
        uint16[3] memory wrong = [uint16(6), 30, 14];
        for (uint256 i; i < 3; ++i) {
            x.e.counted = wrong[i];
            if (i == 2) {
                for (uint256 k; k < 3; ++k) {
                    x.e.rows[k].rootSuccesses = 8;
                    x.e.rows[k].nextCollectorWeight = 0;
                }
            }
            vm.expectRevert(InvalidEvidence.selector);
            choose(x);
        }
    }

    function test_thresholdsAreThoseOfTheRoot() public {
        for (uint256 i; i < 3; ++i) {
            Input memory x = sample(4, 5, false);
            if (i == 0) x.p.turnMin = 3;
            else if (i == 1) x.p.poorRate = Rate(1, 3);
            else x.p.healthyRate = Rate(3, 4);
            vm.expectRevert(InvalidPolicy.selector);
            choose(x);
        }
    }
}
