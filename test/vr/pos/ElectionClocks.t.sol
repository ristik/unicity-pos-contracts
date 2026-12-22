// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {PosBase} from "./PosBase.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";

contract ElectionClocksTest is PosBase {
    function _work() private {
        vm.prank(MULTISIG);
        uint64 id =
            vr.queue(VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE)));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
    }

    function test_adapterExposesBothClocks() public view {
        (bool ok, bytes memory data) =
            ADAPTER.staticcall(abi.encodeWithSignature("maxElectionInterval()"));
        assertTrue(ok);
        assertEq(data, abi.encode(uint64(200), uint64(400)));
    }

    function test_watchdogWaitsForCertifiedTime() public {
        _work();
        // Compare both sides of the deadline from the same scheduled state.
        // The early Service reservation would otherwise leave an open output.
        uint256 snap = vm.snapshotState();
        _advance(vr.activeModule().stallDeadline + 1, 399);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.HEALTHY);
        assertTrue(vm.revertToState(snap));
        _advance(vr.activeModule().stallDeadline + 1, 400);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.STALLED);
    }

    function _faultWithClosedAttempt() private {
        _work();
        bytes32 rid = _electFromStake();
        _closedRecord(rid);
        vm.etch(ADAPTER, hex"60006000fd");
        _vrApply(32);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(vr.openOutput(), bytes32(0));
    }

    function test_nativeProgressLeads() public {
        _faultWithClosedAttempt();
        _advance(200, 399);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_NOT_DUE);
        _advance(0, 1);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
    }

    function test_nativeTimeLeads() public {
        _faultWithClosedAttempt();
        _advance(199, 1000);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_NOT_DUE);
        _advance(1, 0);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
    }

    function test_slowEvmDoesNotReplaySkippedNativeAttempts() public {
        _faultWithClosedAttempt();
        _advance(2000, 1000);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        _closedRecord(rid);
        _advance(0, 0);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_DISABLED);
        _vrApply(32);
        _advance(0, 0);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_NOT_DUE);
        _advance(200, 400);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
    }
}
