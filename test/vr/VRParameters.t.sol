// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {VRBase} from "./VRBase.sol";
import {VRShared} from "../../src/vr/VRShared.sol";
import {VRChanges} from "../../src/vr/VRChanges.sol";
import {VRC} from "../../src/vr/VRConstants.sol";
import {Timing} from "../../src/vr/Pace.sol";
import {Member, OutputView} from "../../src/vr/VRTypes.sol";

/// @notice The result for a timing record with the gas that a generation without a stake custody gives its election call.
contract VRParametersGasTest is VRBase {
    function setUp() public {
        _setUpVR(16, 1, 16, 16);
    }

    function test_sixteenMembersColdWithinTheElectionPrice() public {
        uint64 id = _queueScheduled(VRC.K_SET_PARAMETERS, _timingPayload(800, 400, 10_000, 18_000));
        vm.cool(VR_ADDR);
        vm.cool(address(seal));
        vm.cool(repairFacet);
        vm.prank(VRC.SYSTEM_CALLER);
        uint256 g = gasleft();
        assertEq(vr.elect{gas: 9_900_000}(keccak256("cold")), VRC.ELECT_RESERVED);
        emit log_named_uint("cold parameter election gas, 16 members", g - gasleft());
        assertEq(vr.change(id).boundTo, vr.openOutput());
    }

    /// A healthy module searches in every block and finds nothing. The record has every second block, the search the others.
    function test_recordAndSearchTakeTurns() public {
        uint64 id = _queueScheduled(VRC.K_SET_PARAMETERS, _timingPayload(800, 400, 10_000, 18_000));
        module.setMode(1, 7); // elect burns its allowance, then answers
        module.setElect(VRC.ELECT_NO_CANDIDATE, false, 0);
        assertEq(_funded(), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.change(id).state, VRC.CH_SCHEDULED);
        assertEq(_funded(), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(vr.change(id).boundTo, vr.openOutput());
        // the root returns: the search has the first block after the gap again
        bytes32 rid = vr.openOutput();
        _recRecoveryAck(rid);
        _recBoundary(rid, _nextEpoch(), true, 0);
        _applyAll();
        _advance(VRC.MIN_EPOCH_GAP, 1);
        assertEq(_funded(), VRC.ELECT_NO_CANDIDATE);
        assertEq(_funded(), VRC.ELECT_RESERVED);
        _acknowledge(vr.openOutput(), 0);
        assertEq(vr.change(id).state, VRC.CH_ACTIVE);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        assertEq(_funded(), VRC.ELECT_NO_CANDIDATE);
        assertEq(_funded(), VRC.ELECT_NO_CANDIDATE);
    }

    /// The election call with the gas of a generation without a stake custody, in a new block.
    function _funded() private returns (uint8 outcome) {
        _advance(1, 1);
        vm.prank(VRC.SYSTEM_CALLER);
        outcome = vr.elect{gas: 9_900_000}(keccak256(abi.encode("funded", block.number)));
    }
}

/// @notice The timing record (SetParameters): its places in the queue, the order of records, the registry's own result and its ends.
/// The genesis record is 800/500/10,000/18,000 ms.
contract VRParametersTest is VRBase {
    uint8 internal constant REVERT = 1;
    uint8 internal constant BURN = 2;
    uint8 internal constant S_ELECT = 1;

    function setUp() public {
        _setUpVR(5, 1, 5, 16);
    }

    function _refused(uint8 kind, bytes memory payload, uint8 code) internal {
        vm.prank(governor);
        vm.expectRevert(abi.encodeWithSelector(VRShared.QueueRefused.selector, code));
        vr.queue(kind, payload);
    }

    function _record(uint64 earlyEnd) internal returns (uint64) {
        return _queue(VRC.K_SET_PARAMETERS, _timingPayload(800, earlyEnd, 10_000, 18_000));
    }

    function _scheduled(uint64 earlyEnd) internal returns (uint64 id) {
        id = _record(earlyEnd);
        _passDelays();
        vr.execute(id);
    }

    function _slot(uint256 i) private pure returns (bytes32) {
        uint256 base =
            uint256(keccak256(abi.encode(uint256(keccak256("unicity.vr.registry.v1")) - 1)));
        return bytes32((base & ~uint256(0xff)) + i);
    }

    function _is(uint64 id, uint8 state, uint8 reason) internal view {
        assertEq(vr.change(id).state, state);
        assertEq(vr.change(id).rejectReason, reason);
    }

    function _inForce(uint64 id, uint64 earlyEnd) internal view returns (uint64 firstBlock) {
        (Timing memory t, uint32 version, uint64 changeId, uint64 first) = vr.parameters();
        assertEq(abi.encode(t), abi.encode(Timing(800, earlyEnd, 10_000, 18_000)));
        assertEq(version, 1);
        assertEq(changeId, id);
        return first;
    }

    /// @dev The next election makes the registry's own result: the committee unchanged, and only this change.
    function _own(uint64 id) internal returns (bytes32 rid) {
        assertEq(_elect(), VRC.ELECT_RESERVED);
        rid = vr.openOutput();
        OutputView memory o = vr.output(rid);
        assertEq(o.state, VRC.OUT_PUBLISHED);
        assertTrue(o.native);
        assertEq(o.moduleTag, VRC.REGISTRY_NATIVE);
        assertEq(o.changes.length, 1);
        assertEq(o.changes[0], id);
        assertEq(vr.change(id).boundTo, rid);
        _is(id, VRC.CH_BOUND, 0);
        Member[] memory sitting = vr.committee();
        assertEq(o.members.length, sitting.length);
        for (uint256 i = 0; i < sitting.length; ++i) {
            assertTrue(o.members[i].exposureDigest != sitting[i].exposureDigest);
            o.members[i].exposureDigest = sitting[i].exposureDigest;
        }
        assertEq(abi.encode(o.members), abi.encode(sitting));
    }

    function _returned(bytes32 rid) internal {
        _returned(rid, 0);
    }

    function _returned(bytes32 rid, uint16 bitmap) internal {
        _recRecoveryAck(rid);
        _recBoundary(rid, _nextEpoch(), true, bitmap);
        _applyAll();
        assertEq(_state(rid), VRC.OUT_RECOVERED);
    }

    function _closed(bytes32 rid) internal {
        _recRejected(rid, VRC.REJ_EXPIRED);
        _recClosed(rid);
        _applyAll();
        assertEq(_state(rid), VRC.OUT_CLOSED);
    }

    // ---------------------------------------------------------------------------------------------
    // queue
    // ---------------------------------------------------------------------------------------------

    function test_aFullQueueStillTakesTwoRecords() public {
        for (uint256 i = 0; i < VRC.MAX_PENDING_CHANGES - VRC.MAX_PENDING_PARAMETERS; ++i) {
            _queue(VRC.K_COMMITTEE_LIMITS, _limitsPayload(1, 5, 16));
        }
        _refused(VRC.K_COMMITTEE_LIMITS, _limitsPayload(1, 5, 16), VRChanges.TOO_MANY_PENDING);
        uint64 first = _record(400);
        _record(300);
        _refused(
            VRC.K_SET_PARAMETERS,
            _timingPayload(800, 200, 10_000, 18_000),
            VRChanges.TOO_MANY_PENDING
        );
        assertEq(vr.pendingChanges().length, VRC.MAX_PENDING_CHANGES);
        // a place of a record is only for a record
        vm.prank(governor);
        vr.cancel(first);
        _refused(VRC.K_COMMITTEE_LIMITS, _limitsPayload(1, 5, 16), VRChanges.TOO_MANY_PENDING);
        _record(200);
    }

    function test_queueRefusesValuesVersionAndAMissingGenesisRecord() public {
        _refused(VRC.K_SET_PARAMETERS, _timingPayload(800, 500, 10_000, 15_999), VRChanges.TIMING);
        _refused(VRC.K_SET_PARAMETERS, _timingPayload(uint64(1) << 31, 500, 1, 1), VRChanges.TIMING);
        _refused(
            VRC.K_SET_PARAMETERS,
            abi.encode(uint32(2), uint64(800), uint64(500), uint64(10_000), uint64(18_000)),
            VRChanges.TIMING
        );
        vm.store(VR_ADDR, _slot(63), 0);
        _refused(
            VRC.K_SET_PARAMETERS, _timingPayload(800, 400, 10_000, 18_000), VRChanges.NO_PARAMETERS
        );
    }

    // ---------------------------------------------------------------------------------------------
    // order
    // ---------------------------------------------------------------------------------------------

    function test_greatestNumberWinsInEitherOrder() public {
        uint64 a = _record(400);
        uint64 b = _record(300);
        _passDelays();
        vr.execute(a);
        vr.execute(b);
        _is(a, VRC.CH_REJECTED, VRC.R_SUPERSEDED);
        _is(b, VRC.CH_SCHEDULED, 0);
        uint64 c = _record(200);
        _passDelays();
        vr.execute(c);
        _is(b, VRC.CH_REJECTED, VRC.R_SUPERSEDED);
        a = _record(400);
        b = _queueAfterCancel(c);
        _passDelays();
        vr.execute(b);
        vr.execute(a);
        _is(a, VRC.CH_REJECTED, VRC.R_SUPERSEDED);
        _is(b, VRC.CH_SCHEDULED, 0);
        assertEq(vr.pendingChanges().length, 1);
        _acknowledge(_own(b), 0);
        _inForce(b, 300);
    }

    function _queueAfterCancel(uint64 id) private returns (uint64) {
        vm.prank(governor);
        vr.cancel(id);
        return _record(300);
    }

    /// Both calls in one block, before the election of that block.
    function test_twoRecordsScheduledInOneBlock() public {
        uint64 a = _record(400);
        uint64 b = _record(300);
        _passDelays();
        uint256 number = block.number;
        vr.execute(b);
        vr.execute(a);
        assertEq(block.number, number);
        _acknowledge(_own(b), 0);
        _inForce(b, 300);
        _is(a, VRC.CH_REJECTED, VRC.R_SUPERSEDED);
    }

    function test_supersededStaysOutAfterCancel() public {
        uint64 a = _record(400);
        uint64 b = _record(300);
        _passDelays();
        vr.execute(b);
        vm.prank(governor);
        vr.cancel(b);
        vr.execute(a);
        _is(a, VRC.CH_REJECTED, VRC.R_SUPERSEDED);
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        _inForce(0, 500);
    }

    function test_releasedBelowTheGreatestIsRejected() public {
        for (uint256 i = 0; i < 2; ++i) {
            uint64 a = _scheduled(400);
            uint64 b = _record(300);
            bytes32 rid = _own(a);
            _passDelays();
            vr.execute(b);
            _is(a, VRC.CH_BOUND, 0);
            if (i == 0) _returned(rid);
            else _closed(rid);
            _is(a, VRC.CH_REJECTED, VRC.R_SUPERSEDED);
            _is(b, VRC.CH_SCHEDULED, 0);
            vm.prank(governor);
            vr.cancel(b);
        }
        _inForce(0, 500);
    }

    function test_boundRecordEndsByItsVerdict() public {
        uint64 a = _scheduled(400);
        uint64 b = _record(300);
        bytes32 rid = _own(a);
        _passDelays();
        vr.execute(b);
        _acknowledge(rid, 0);
        _is(a, VRC.CH_ACTIVE, 0);
        assertEq(_inForce(a, 400), block.number + 1);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _acknowledge(_own(b), 0);
        _is(b, VRC.CH_ACTIVE, 0);
        _inForce(b, 300);
        assertEq(vr.pendingChanges().length, 0);
    }

    // ---------------------------------------------------------------------------------------------
    // the registry's own result
    // ---------------------------------------------------------------------------------------------

    function test_ordinaryResultGoesFirstAndNeverBindsARecord() public {
        uint64 id = _scheduled(400);
        uint64 fee = _queueScheduled(
            VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE))
        );
        bytes32 rid = _rid("ordinary");
        assertEq(_moduleReserve(rid, true), VRC.ELECT_RESERVED);
        assertEq(vr.output(rid).changes.length, 1);
        assertEq(vr.output(rid).changes[0], fee);
        _is(id, VRC.CH_SCHEDULED, 0);
        _acknowledge(rid, 0);
        assertEq(_elect(), VRC.ELECT_NOT_DUE, "within the gap");
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _acknowledge(_own(id), 0);
        _inForce(id, 400);
    }

    /// The module fails in the same call, so the registry is in repair mode when the record has its turn. Repair goes on after it.
    function test_recordAfterAFailedElectionInTheSameCall() public {
        uint64 id = _scheduled(400);
        module.setMode(S_ELECT, REVERT);
        bytes32 rid = _own(id);
        assertEq(vr.health(), VRC.FAULTED);
        _acknowledge(rid, 0);
        _inForce(id, 400);
        assertEq(vr.health(), VRC.FAULTED, "the module is still to be replaced");
        uint64 limits = _queueScheduled(VRC.K_COMMITTEE_LIMITS, _limitsPayload(2, 5, 16));
        id = _scheduled(300);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        rid = vr.openOutput();
        assertEq(vr.output(rid).changes.length, 1);
        assertEq(vr.output(rid).changes[0], limits);
        _acknowledge(rid, 0);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _acknowledge(_own(id), 0);
        _inForce(id, 300);
    }

    function test_noWorkDeadlineFromARecord() public {
        _scheduled(400);
        progress += vr.activeModule().stallDeadline + 1;
        ucTime += 30 days;
        seal.setClock(progress, ucTime);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.HEALTHY);
        assertTrue(vr.output(vr.openOutput()).native);
    }

    /// The gap counts from the progress in the record of the roots, not from the block that applies it.
    function test_gapCountsFromTheAcknowledgementRecord() public {
        uint64 id = _scheduled(400);
        bytes32 rid = _own(id);
        uint64 next = _record(300);
        _passDelays();
        vr.execute(next);
        _recAck(rid);
        uint64 origin = progress;
        _advance(60, 60);
        _recBoundary(rid, _nextEpoch(), false, 0);
        _applyAll();
        _advance(39, 39);
        assertEq(progress, origin + VRC.MIN_EPOCH_GAP - 1);
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        _advance(1, 1);
        _own(next);
    }

    function test_unappliedRecordsKeepTheResultBack() public {
        uint64 id = _scheduled(400);
        bytes32 rid = _own(id);
        _closed(rid);
        _recClosed(rid); // changes nothing any more
        assertEq(_elect(), VRC.ELECT_DISABLED);
        _applyAll();
        _own(id);
    }

    function test_aStepTooFarIsRejected() public {
        uint64 id = _queueScheduled(VRC.K_SET_PARAMETERS, _timingPayload(800, 500, 31_000, 50_000));
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        _is(id, VRC.CH_REJECTED, VRC.R_STEP);
        _inForce(0, 500);
    }

    /// The module burns its allowance. What is left is too little for the record, which has another turn in the next block.
    function test_tooLittleGasIsAnotherTurnInTheNextBlock() public {
        uint64 id = _scheduled(400);
        module.setMode(S_ELECT, BURN);
        vm.prank(VRC.SYSTEM_CALLER);
        uint8 outcome = vr.elect{gas: 9_900_000}(keccak256("short"));
        _is(id, VRC.CH_SCHEDULED, 0);
        assertEq(outcome, VRC.ELECT_NO_CANDIDATE);
        _own(id);
    }

    // ---------------------------------------------------------------------------------------------
    // ends
    // ---------------------------------------------------------------------------------------------

    function test_refusedAtTheBoundaryIsRejected() public {
        uint64 id = _scheduled(400);
        _acknowledge(_own(id), 1);
        _is(id, VRC.CH_REJECTED, VRC.V_CONFLICT);
        _inForce(0, 500);
        assertEq(vr.pendingChanges().length, 0);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
    }

    function test_returnedGoesBackToScheduled() public {
        uint64 id = _scheduled(400);
        bytes memory waiting = abi.encode(vr.change(id));
        for (uint256 i = 0; i < 2; ++i) {
            _returned(_own(id));
            assertEq(abi.encode(vr.change(id)), waiting);
            _inForce(0, 500);
            _advance(VRC.MIN_EPOCH_GAP, 1);
        }
        _acknowledge(_own(id), 0);
        _inForce(id, 400);
    }

    /// A return never takes the record in force from it, whatever the bit says, also when a later record is scheduled between the
    /// acknowledgement and the Boundary.
    function test_returnWithEitherBitAndALateBoundary() public {
        for (uint16 bit = 0; bit < 2; ++bit) {
            uint64 a = _scheduled(400);
            bytes32 rid = _own(a);
            _returned(rid, bit);
            _is(a, VRC.CH_SCHEDULED, 0);
            uint64 b = _record(300);
            _passDelays();
            rid = _own(a);
            _recRecoveryAck(rid);
            _applyAll();
            vr.execute(b);
            _is(a, VRC.CH_BOUND, 0);
            _advance(50, 50);
            _recBoundary(rid, _nextEpoch(), true, bit);
            _applyAll();
            _is(a, VRC.CH_REJECTED, VRC.R_SUPERSEDED);
            _is(b, VRC.CH_SCHEDULED, 0);
            _inForce(0, 500);
            vm.prank(governor);
            vr.cancel(b);
            _passDelays();
        }
    }

    function test_cancelledAfterAReturn() public {
        uint64 id = _scheduled(400);
        _returned(_own(id));
        vm.prank(governor);
        vr.cancel(id);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        _inForce(0, 500);
    }

    /// A closed result's record is judged again against the record in force. Here the record in force is written by the test.
    function test_closedIsJudgedAfresh() public {
        uint64 id = _queueScheduled(VRC.K_SET_PARAMETERS, _timingPayload(800, 500, 12_000, 20_000));
        _closed(_own(id));
        _is(id, VRC.CH_SCHEDULED, 0);
        uint256 word = 800 | (500 << 64) | (5_000 << 128) | (uint256(12_000) << 192);
        vm.store(VR_ADDR, _slot(62), bytes32(word));
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        _is(id, VRC.CH_REJECTED, VRC.R_STEP);
    }

    function test_secondCorrectionAfterAReturn() public {
        uint64 a = _scheduled(400);
        _returned(_own(a));
        uint64 b = _scheduled(300);
        _is(a, VRC.CH_REJECTED, VRC.R_SUPERSEDED);
        _returned(_own(b));
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _acknowledge(_own(b), 0);
        _inForce(b, 300);
        assertEq(vr.pendingChanges().length, 0);
    }
}
