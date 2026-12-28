// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {R2} from "./Round2.t.sol";
import {RecordKind, RecoveryAckData} from "../../../src/p85/P85Types.sol";
import {ChangeView, Member} from "../../../src/vr/VRTypes.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {Departure, Seat} from "../../../src/p85/quality/QualityTypes.sol";
import {QualityResult} from "../../../src/vr/Quality.sol";

/// @notice A scheduled removal through governed elections: the result that performs it is published, the root returns to the
/// acknowledged committee, and a later election performs the same change.
contract ReturnedRemovalTest is R2 {
    constructor() {
        genesisSize = 9;
    }

    function _queueRemoval(uint64 member) private returns (uint64 id) {
        vm.prank(MULTISIG);
        id = vr.queue(VRC.K_FORCE_REMOVE, abi.encode(member));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
    }

    function _publishNext() private returns (bytes32 rid) {
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
    }

    function _performs(bytes32 rid, uint64 change, uint256 seat) private view {
        ChangeView memory c = vr.change(change);
        assertEq(c.state, VRC.CH_BOUND);
        assertEq(c.boundTo, rid);
        (bool found, QualityResult memory r) = quality.qualityOutput(rid);
        assertTrue(found);
        assertEq(r.departures[seat], uint8(Departure.GovernanceRemoval));
    }

    function _exactReturn(bytes32 rid) private {
        (,,,, Seat[] memory before) = quality.qualityAssignment();
        _advance(10, 10);
        lastH = 150 + progress;
        pushRecord(
            RecordKind.Closure, closureData(custody.lastAckedAssignment(), lastH, "incumbent")
        );
        pushRecord(
            RecordKind.Closure, closureData(election.result(rid).assignmentID, lastH, "primary")
        );
        pushRecord(
            RecordKind.RecoveryAck,
            abi.encode(
                RecoveryAckData(
                    rid,
                    keccak256(abi.encode("returned", rid)),
                    progress + 5,
                    progress + 6,
                    lastH,
                    160 + progress,
                    161 + progress,
                    3,
                    3
                )
            )
        );
        _boundaryRecord(rid, true);
        while (vr.recordCursor() != roots.recordCount()) _vrApply(1);
        assertEq(_state(rid), VRC.OUT_RECOVERED);
        assertEq(vr.health(), VRC.HEALTHY);
        (, uint64 root, uint64 shard,, Seat[] memory carried) = quality.qualityAssignment();
        assertEq(abi.encode(before), abi.encode(carried));
        Member[] memory roster = vr.committee();
        bytes[] memory keys = new bytes[](roster.length);
        uint64[] memory votes = new uint64[](roster.length);
        for (uint256 i; i < roster.length; ++i) {
            keys[i] = vr.identity(roster[i].id).current.rootKey;
            votes[i] = roster[i].weight;
        }
        roots.installEpoch(root, 1, false, 0, 1, 0, keys, votes);
        roots.prepareQuality(ORIGIN, root, shard);
    }

    function test_returnedRemovalIsPerformedByTheNextElection() public {
        uint64 id = _queueRemoval(2);
        bytes memory scheduled = abi.encode(vr.change(id));
        for (uint256 i; i < 2; ++i) {
            bytes32 rid = _publishNext();
            _performs(rid, id, 1);
            _exactReturn(rid);
            assertTrue(_seated(2));
            assertEq(abi.encode(vr.change(id)), scheduled);
            assertEq(vr.pendingChanges().length, 1);
        }
        bytes32 last = _publishNext();
        _performs(last, id, 1);
        _ackR2(last);
        assertFalse(_seated(2));
        assertEq(vr.committee().length, 8);
        assertEq(vr.change(id).state, VRC.CH_ACTIVE);
        assertEq(vr.pendingChanges().length, 0);

        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.committee().length, 8);
        assertEq(vr.change(id).state, VRC.CH_ACTIVE);
    }

    function test_removalCancelledAfterAReturnIsNotPerformed() public {
        uint64 id = _queueRemoval(2);
        _exactReturn(_publishNext());
        vm.prank(MULTISIG);
        vr.cancel(id);
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_NO_CANDIDATE);
        assertTrue(_seated(2));
        assertEq(vr.change(id).state, VRC.CH_CANCELLED);
    }

    function test_onlyTheRemovalWaitsAgainAfterAReturn() public {
        uint64 id = _queueRemoval(2);
        uint64 fee = _fee();
        bytes32 rid = _publishNext();
        _performs(rid, id, 1);
        assertEq(vr.change(fee).state, VRC.CH_BOUND);
        _exactReturn(rid);
        assertEq(vr.change(id).state, VRC.CH_SCHEDULED);
        assertEq(vr.change(fee).state, VRC.CH_ACTIVE);
        rid = _publishNext();
        assertEq(vr.output(rid).changes.length, 1);
        _performs(rid, id, 1);
        _ackR2(rid);
        assertEq(vr.change(id).state, VRC.CH_ACTIVE);
        assertFalse(_seated(2));
    }
}
