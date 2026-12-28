// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {BindingSetup, Registration} from "./RegistryBudget.t.sol";
import {ElectionParams} from "../../../src/p85/P85Types.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {QualityEvidence, QualityRow, Departure} from "../../../src/p85/quality/QualityTypes.sol";
import {Quality, QualityResult} from "../../../src/vr/Quality.sol";

contract LostMemberMarksTest is BindingSetup {
    constructor() {
        genesisSize = 9;
    }

    function _bondUnit() internal pure override returns (uint128) {
        return uint128(10 * UCT);
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return i == 0 ? 200 * UCT : 100 * UCT;
    }

    bytes32 private resultId;

    function _flags(uint64 id) private view returns (uint8 marks) {
        (,, marks) = quality.qualityOffer(id);
    }

    function _election(bool silent, bool hold) private returns (uint8 outcome) {
        return _measure(silent, hold, false, false);
    }

    function _measure(bool silent, bool hold, bool poorService, bool shortSample)
        private
        returns (uint8 outcome)
    {
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        if (silent) {
            e.rows[1] = QualityRow(0, 0, 1, 0, 1, 0, 0, 0, 6, 0);
            e.collectorWeight -= 10;
        }
        if (poorService) e.rows[1].evmSuccesses = 0;
        if (shortSample) e.rows[2].evmTurns = e.rows[2].evmSuccesses = 1;
        if (hold) {
            for (uint256 i; i < 5; ++i) {
                e.rows[i].evmSuccesses = 4;
            }
        }
        return _consume(e);
    }

    function _consume(QualityEvidence memory e) private returns (uint8 outcome) {
        outcome = consume(e);
        assertEq(vr.health(), VRC.HEALTHY);
        if (outcome == VRC.ELECT_RESERVED) {
            bytes32 rid = vr.openOutput();
            resultId = rid;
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

    function test_shortSampleWithParticipationClearsSilence() public {
        assertEq(_election(true, false), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 1);
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        e.rows[1].evmTurns = 3;
        e.rows[1].evmSuccesses = 0;
        e.rows[1].rootTurns = e.rows[1].rootSuccesses = 0;
        assertEq(_consume(e), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 0);
        assertEq(_election(true, false), VRC.ELECT_NO_CANDIDATE);
        assertTrue(_seated(2));
        assertEq(_flags(2), 1);
    }

    function test_rootSuccessAloneClearsSilence() public {
        assertEq(_election(true, false), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 1);
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        e.rows[1] = QualityRow(0, 0, 1, 0, 1, 1, 1, 0, 3, 0);
        e.collectorWeight -= 10;
        assertEq(_consume(e), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 0);
        assertEq(_election(true, false), VRC.ELECT_NO_CANDIDATE);
        assertTrue(_seated(2));
        assertEq(_flags(2), 1);
    }

    function test_shortSampleWithoutActivityPreservesSilence() public {
        assertEq(_election(true, false), VRC.ELECT_NO_CANDIDATE);
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        e.rows[1] = QualityRow(0, 0, 1, 0, 1, 0, 0, 0, 3, 0);
        e.collectorWeight -= 10;
        assertEq(_consume(e), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 1);
    }

    function test_shortSampleLeavesOtherMarksIndependent() public {
        vm.prank(vm.addr(ownerPk(3)));
        custody.requestRetirement(4);
        assertEq(_measure(true, false, false, true), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 1);
        assertEq(_flags(3), 0);
        assertEq(_flags(4), 2);
    }

    function test_poorMemberCanLeaveAfterWaiting() public {
        vm.prank(vm.addr(ownerPk(1)));
        custody.requestRetirement(2);
        assertEq(_measure(false, false, true, false), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 2);
        assertEq(_measure(false, false, true, false), VRC.ELECT_RESERVED);
        assertFalse(_seated(2));
        _reason(Departure.VoluntaryExit);
    }

    function test_scheduledRemovalOfSilentMember() public {
        vm.prank(MULTISIG);
        uint64 changeId = vr.queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(2)));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(changeId);
        assertEq(_election(true, false), VRC.ELECT_NO_CANDIDATE);
        assertEq(_flags(2), 1);
        assertEq(_election(true, false), VRC.ELECT_RESERVED);
        assertFalse(_seated(2));
        _reason(Departure.GovernanceRemoval);
    }

    function _reason(Departure expected) private view {
        (bool found, QualityResult memory r) = quality.qualityOutput(resultId);
        assertTrue(found);
        assertEq(r.departures[1], uint8(expected));
    }

    function test_markedMemberWithStagedKeys() public {
        assertEq(_election(true, false), VRC.ELECT_NO_CANDIDATE);
        uint256 pk = 0x9102;
        Registration memory r = _rotatedEvm(1, pk);
        _admitWords(2, ownerPk(1), pk, r);
        _stageWords(2, ownerPk(1), rootPk(1), pk, r);
        evmPkOf[2] = pk;
        assertEq(_election(true, false), VRC.ELECT_RESERVED);
        assertFalse(_seated(2));
        _reason(Departure.PoorService);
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

contract BindingAllowanceTest is BindingSetup {
    constructor() {
        genesisSize = 7;
    }

    function _bondUnit() internal pure override returns (uint128) {
        return uint128(10 * UCT);
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        uint256[7] memory votes = [uint256(14), 13, 10, 17, 11, 10, 10];
        return votes[i] * 10 * UCT;
    }

    function _electionParams() internal pure override returns (ElectionParams memory p) {
        p = super._electionParams();
        p.nMin = 7;
    }

    function _step() private {
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        e.rows[0] = QualityRow(0, 0, 1, 0, 1, 0, 0, 0, 6, 0);
        e.collectorWeight -= 14;
        assertEq(consume(e), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.HEALTHY);
        (,, uint8 marks) = quality.qualityOffer(1);
        assertEq(marks, 1);
    }

    function test_keyChangeKeepsAllowance() public {
        _step();
        uint256 pk = 0x9101;
        Registration memory r = _rotatedEvm(0, pk);
        _admitWords(1, ownerPk(0), pk, r);
        _stageWords(1, ownerPk(0), rootPk(0), pk, r);
        _step();
        assertTrue(_seated(1));
    }
}
