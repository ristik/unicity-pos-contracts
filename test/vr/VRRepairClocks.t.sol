// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {VRBase} from "./VRBase.sol";
import {MockModule} from "./VRMocks.sol";
import {VRC} from "../../src/vr/VRConstants.sol";

import {IQualityAdapter} from "../../src/vr/Quality.sol";

abstract contract RepairClockBase is VRBase {
    function _mockClocks(uint64 rounds, uint64 seconds_) internal {
        module = new MockModule(POA_TAG);
        vm.mockCall(
            address(module),
            abi.encodeWithSelector(module.maxElectionInterval.selector),
            abi.encode(uint64(600), uint64(1200))
        );
        vm.mockCall(
            address(module),
            abi.encodeWithSelector(IQualityAdapter.minEmergencyInterval.selector),
            abi.encode(rounds, seconds_)
        );
    }
}

contract TiedRemovalClockTest is RepairClockBase {
    function deployWithClocks(uint64 rounds, uint64 seconds_) external {
        _mockClocks(rounds, seconds_);
        _setUpVR(7, 1, 7, 16);
    }

    function test_refuseMismatchedEmergencyClocks() public {
        vm.expectRevert();
        this.deployWithClocks(599, 1200);
        vm.expectRevert();
        this.deployWithClocks(600, 1201);
    }

    function test_firstOverdueFeasibleBeatsEarlierIdAtEqualProgress() public {
        _mockClocks(600, 1200);
        _setUpVR(7, 1, 7, 16);
        vm.clearMockedCalls();
        uint64 later = _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(3)));
        uint64 earlier = _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        _passDelays();
        vr.execute(earlier);
        _advance(0, 1);
        vr.execute(later);
        assertEq(vr.change(earlier).scheduledAt, vr.change(later).scheduledAt);
        _advance(vr.activeModule().stallDeadline + 1, 1199);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.STALLED);
        assertEq(_changeState(earlier), VRC.CH_BOUND, "overdue removal must be bound");
        assertEq(_changeState(later), VRC.CH_SCHEDULED);
    }
}

contract VRRepairClocksTest is RepairClockBase {
    function setUp() public {
        _mockClocks(600, 1200);
        _setUpVR(5, 1, 5, 16);
        vm.clearMockedCalls();
    }

    function test_forceRemoveAgesOnBothClocks() public {
        _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        _advance(vr.activeModule().stallDeadline + 1, 1199);
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        assertEq(vr.health(), VRC.HEALTHY);
        _advance(0, 1);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.STALLED);
    }

    function test_timeAloneDoesNotStallAndCancelledWorkRestarts() public {
        uint64 id = _queueScheduled(VRC.K_COMMITTEE_LIMITS, _limitsPayload(1, 5, 16));
        _advance(vr.activeModule().stallDeadline, 100000);
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        assertEq(vr.health(), VRC.HEALTHY);
        vr.cancel(id);
        _queueScheduled(VRC.K_COMMITTEE_LIMITS, _limitsPayload(1, 5, 16));
        _advance(vr.activeModule().stallDeadline + 1, 1199);
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        assertEq(vr.health(), VRC.HEALTHY);
    }

    function _pair(bool recovery) private {
        _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        bytes32 rid = _rid("ordinary");
        assertEq(_moduleReserve(rid, true), VRC.ELECT_RESERVED);
        _advance(200, 400);
        if (recovery) _recRecoveryAck(rid);
        else _recAck(rid);
        _advance(200, 400);
        _recBoundary(rid, _nextEpoch(), recovery, 0);
        _apply(1);
        assertEq(_elect(), VRC.ELECT_DISABLED);
        _apply(1);
        module.setMode(1, 1);
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
    }

    function test_ackUsesRecordClocksNotLaterBoundaryOrApplication() public {
        _pair(false);
        _advance(400, 799);
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        _advance(0, 1);
        assertEq(_elect(), VRC.ELECT_RESERVED);
    }

    function test_recoveryRetainsAttemptClocks() public {
        _pair(true);
        _advance(199, 400);
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        _advance(1, 0);
        assertEq(_elect(), VRC.ELECT_RESERVED);
    }

    function test_noCandidateConsumesExactlyOneAttempt() public {
        _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        module.setElect(VRC.ELECT_NO_CANDIDATE, false, 0);
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        module.setMode(1, 1);
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(_elect(), VRC.ELECT_NOT_DUE);
        _advance(600, 1200);
        assertEq(_elect(), VRC.ELECT_RESERVED);
    }
}
