// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {R2} from "./Round2.t.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {QualityEvidence, QualityRow} from "../../../src/p85/quality/QualityTypes.sol";
import {Quality} from "../../../src/vr/Quality.sol";

contract LostMemberMarksTest is R2 {
    constructor() {
        genesisSize = 9;
    }

    function _bondUnit() internal pure override returns (uint128) {
        return uint128(10 * UCT);
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return i == 0 ? 200 * UCT : 100 * UCT;
    }

    function _flags(uint64 id) private view returns (uint8 marks) {
        (,, marks) = quality.qualityOffer(id);
    }

    function _election(bool silent, bool hold) private returns (uint8 outcome) {
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        if (silent) {
            e.rows[1] = QualityRow(0, 0, 1, 0, 1, 0, 0, 0, 6, 0);
            e.collectorWeight -= 10;
        }
        if (hold) {
            for (uint256 i; i < 5; ++i) {
                e.rows[i].evmSuccesses = 4;
            }
        }
        outcome = consume(e);
        assertEq(vr.health(), VRC.HEALTHY);
        if (outcome == VRC.ELECT_RESERVED) {
            bytes32 rid = vr.openOutput();
            assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
            _ackR2(rid);
        }
    }

    function test_requestedExitWaitsOneElectionWithoutAnApplicant() public {
        vm.prank(vm.addr(ownerPk(1)));
        custody.requestRetirement(2);
        assertEq(_election(false, false), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 2);
        assertEq(_election(false, true), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 2);
        assertEq(_election(false, false), VRC.ELECT_RESERVED);
        assertFalse(_seated(2));
        assertEq(_flags(2), 0);
    }

    function test_silenceMustRepeatAcrossCompleteMeasurements() public {
        assertEq(_election(true, false), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 1);
        assertEq(_election(false, false), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 0);
        assertEq(_election(true, false), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 1);
        assertEq(_election(false, true), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 1);
        assertEq(_election(true, false), VRC.ELECT_RESERVED);
        assertFalse(_seated(2));
        assertEq(_flags(2), 0);
        assertEq(_flags(3), 0);
    }

    function test_marksBelongToAnIdentityAndGeneration() public {
        Quality.Waiting storage w = Quality.state().waiting[2];
        w.measuredGeneration = 1;
        w.marks = 3;
        assertEq(Quality.marks(w, 1), 3);
        assertEq(Quality.marks(w, 2), 0);
        assertEq(Quality.marks(Quality.state().waiting[3], 1), 0);
    }
}
