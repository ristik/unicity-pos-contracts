// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {PosBase} from "./PosBase.sol";
import {Limits, RecoveryAckData, RecordKind} from "../../../src/p85/P85Types.sol";
import {IQuality, QualityResult} from "../../../src/vr/Quality.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";

contract PosTopUpTest is PosBase {
    function _manifestLimits() internal pure override returns (Limits memory) {
        return Limits(20, 1, 4, 32);
    }

    function _initialCount() internal pure override returns (uint256) {
        return 9;
    }

    function _initialBond(uint256) internal pure override returns (uint256) {
        return 100 * UCT;
    }

    function _raise(uint256 i, uint256 expected) private {
        address owner = vm.addr(ownerPk(i));
        vm.deal(owner, 100 * UCT);
        vm.prank(owner);
        custody.topUp{value: 100 * UCT}(gid(i), 1, expected);
    }

    function _reserveRaise() private returns (bytes32 rid) {
        for (uint256 i = N_GENESIS; i < 9; ++i) {
            evmPkOf[gid(i)] = evmPk(i);
        }
        _raise(0, 100 * UCT);
        rid = _elect2();
        (, QualityResult memory r) = IQuality(VR_ADDR).qualityOutput(rid);
        assertEq(r.primary[0].principal, 200 * UCT);
        assertEq(r.primary[0].weight, 2);
        assertEq(r.recovery[0].principal, 100 * UCT);
        assertEq(r.recovery[0].weight, 1);
        assertEq(vr.committee()[0].weight, 1);
        bytes32 digest = keccak256(abi.encode(r));
        _raise(0, 200 * UCT);
        (, r) = IQuality(VR_ADDR).qualityOutput(rid);
        assertEq(keccak256(abi.encode(r)), digest);
        assertEq(coverage(1), 300 * UCT);
        assertEq(custody.assignmentPrincipal(election.result(rid).assignmentID, 1), 200 * UCT);
        assertEq(custody.assignmentPrincipal(GENESIS_ASSIGNMENT, 1), 100 * UCT);
        assertFalse(election.reconcileCandidate(rid));
    }

    function test_nineSeatsOnlyInstallTheReservedWeightAtHandoff() public {
        bytes32 rid = _reserveRaise();
        _ackNext(rid);
        assertEq(vr.committee()[0].weight, 2);
        assertEq(vr.committee()[1].weight, 1);
        assertEq(custody.assignmentPrincipal(custody.lastAckedAssignment(), 1), 200 * UCT);
        _raise(1, 100 * UCT);
        bytes32 next = _elect2();
        (, QualityResult memory r) = IQuality(VR_ADDR).qualityOutput(next);
        assertEq(r.primary[0].principal, 300 * UCT);
        assertEq(r.primary[0].weight, 2);
        assertEq(r.primary[1].principal, 200 * UCT);
        assertEq(r.primary[1].weight, 2);
        assertEq(r.recovery[1].weight, 1);
        assertEq(vr.committee()[1].weight, 1);
    }

    function test_recoveryUsesInstalledStakeDespiteTwoRaises() public {
        bytes32 rid = _reserveRaise();
        bytes32 recovery = keccak256("recovered");
        _advance(10, 10);
        pushRecord(
            RecordKind.RecoveryAck,
            abi.encode(
                RecoveryAckData(
                    rid,
                    recovery,
                    progress + 5,
                    progress + 6,
                    120 + progress,
                    progress + 7,
                    progress + 8,
                    3,
                    3
                )
            )
        );
        _boundaryRecord(rid, true);
        _vrApplyAll();
        assertEq(_state(rid), VRC.OUT_RECOVERED);
        assertEq(vr.committee()[0].weight, 1);
        assertEq(custody.lastAckedAssignment(), recovery);
        assertEq(custody.assignmentPrincipal(recovery, 1), 100 * UCT);
        assertEq(coverage(1), 300 * UCT);
    }
}
