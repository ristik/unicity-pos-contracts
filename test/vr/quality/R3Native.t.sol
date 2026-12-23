// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import {R2} from "./Round2.t.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {QualityResult} from "../../../src/vr/Quality.sol";
import {QualityEvidence} from "../../../src/p85/quality/QualityTypes.sol";

/// Eleven 200 UCT seats and one 100 UCT seat. Both 1 and 12 are excluded, and 1 also has a scheduled governance removal.
/// Alone 1 cannot leave. Together with 12 it can.
contract R3NativeTest is R2 {
    constructor() {
        genesisSize = 12;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return (i < 11 ? 200 : 100) * UCT;
    }

    function _go(bool second) internal {
        vm.prank(MULTISIG);
        uint64 id = vr.queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(1)));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
        _exclude(12);
        if (second) _exclude(1);
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
        assertEq(consume(e), VRC.ELECT_NO_CANDIDATE);
        _advance(600, 1200);
        assertEq(gate().path, 3);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        assertEq(vr.change(id).state, VRC.CH_BOUND);
        assertTrue(vr.openOutput() != 0, "native election never binds the removal");
        (, QualityResult memory r) = quality.qualityOutput(vr.openOutput());
        assertEq(r.departures[0], second ? 1 : 3);
        assertEq(r.departures[11], 1);
    }

    function test_scheduledRemovalAfterExclusion() public {
        _go(false);
    }

    function test_exclusionOverridesScheduledRemoval() public {
        _go(true);
    }
}

contract IndependentBondFloorTest is R2 {
    function _initialBond(uint256) internal pure override returns (uint256) {
        return 600 * UCT;
    }

    function _minimumBond() internal pure override returns (uint128) {
        return uint128(150 * UCT);
    }

    function test_governedCeilingIndependentOfFloor() public view {
        assertEq(quality.qualityPolicy().bondUnit, 100 * UCT);
        assertEq(quality.qualityPolicy().minBond, 150 * UCT);
        assertEq(quality.qualityPolicy().maxVotingStake, 200 * UCT);
        assertEq(vr.committee()[0].rawWeight, 2);
        assertEq(custody.assignmentPrincipal(custody.lastAckedAssignment(), 1), 600 * UCT);
    }
}
