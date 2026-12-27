// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {QualityRegistryBase} from "./QualityRegistry.t.sol";
import {QualityHook} from "../pos/PosBase.sol";
import {StakeCustody} from "../../../src/p85/StakeCustody.sol";
import {Evidence} from "../../../src/p85/Evidence.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {QualityResult} from "../../../src/vr/Quality.sol";
import {Offer, Gate, QualityEvidence} from "../../../src/p85/quality/QualityTypes.sol";

contract CommitteeProgressTest is QualityRegistryBase {
    constructor() {
        genesisSize = 8;
    }

    function _initialBond(uint256 i) internal view override returns (uint256) {
        return (genesisSize == 8 && i == 0 ? 200 : 100) * UCT;
    }

    function _case(uint256 index, uint64 round) private returns (bytes32) {
        uint256 pk = rootPk(index);
        Evidence.VoteHeader memory h = Evidence.VoteHeader(NETWORK, 1, compressed(pk), 1, round);
        bytes32 a = custody.lastAckedAssignment();
        return evidence.submitSeatEvidence(
            h,
            rootVote(h, keccak256("a"), pk),
            rootVote(h, keccak256("b"), pk),
            a,
            index,
            custody.assignmentSeat(a, index).exposureID
        );
    }

    function _applicant() private {
        Joiner memory j = _joinPos(100 * UCT);
        evmPkOf[j.id] = j.evmPk;
    }

    function _rotate(uint256 index) private {
        _advance(600, 1200);
        assertEq(QualityHook.run(vr, roots, ORIGIN, vm), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        (bool found, QualityResult memory r) = quality.qualityOutput(rid);
        assertTrue(found);
        assertEq(r.departures[index], 1);
        _ackNext(rid);
    }

    function test_publicRosterTwoRealOffences() public {
        for (uint256 i = 0; i < 5; ++i) {
            _applicant();
        }
        _case(1, 10);
        _case(2, 10);
        assertTrue(evidence.excluded(2) && evidence.excluded(3));
        _rotate(1);
        assertEq(vr.committee()[1].id, 3);
        _rotate(1);
        (, Offer memory a,) = quality.qualityOffer(2);
        assertFalse(a.eligible);
        for (uint256 i = 0; i < vr.committee().length; ++i) {
            assertTrue(vr.committee()[i].id != 2 && vr.committee()[i].id != 3);
        }
    }

    function test_lightestOrdinaryPenaltyWaitsThroughExactReturnWindow() public {
        bytes32 a = _case(7, 10);
        uint256[] memory lots = custody.generationLots(8, 1);
        _applicant();
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        vm.expectRevert(StakeCustody.PenaltyAwaitingDeparture.selector);
        evidence.settleEvidence(a, lots);
        assertEq(evidence.pendingHolds(lots[0]), 1);
        assertEq(lotv(lots[0]).remaining, 100 * UCT);
        _ackNext(rid);
        assertEq(evidence.settleEvidence(a, lots), UCT);
        assertEq(lotv(lots[0]).remaining, 99 * UCT);
    }

    function test_newExclusionAfterReservationStillLosesCoverage() public {
        _applicant();
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        _case(2, 610);
        assertTrue(election.publication(rid).lost);
    }

    function test_minimumBondTwoClaimsWaitForRemoval() public {
        bytes32 a = _case(1, 10);
        bytes32 b = _case(1, 11);
        uint256[] memory lots = custody.generationLots(2, 1);
        vm.prank(vm.addr(ownerPk(1)));
        custody.requestRetirement(2);
        assertEq(evidence.pendingHolds(lots[0]), 2);
        vm.expectRevert(StakeCustody.PenaltyAwaitingDeparture.selector);
        evidence.settleEvidence(a, lots);
        assertEq(evidence.caseInfo(a).cursor, 0);
        _applicant();
        _rotate(1);
        uint256 before = custody.credit(address(this));
        vm.startPrank(address(0xB0B));
        assertEq(evidence.settleEvidence(a, lots), UCT);
        assertEq(evidence.settleEvidence(b, lots), UCT);
        vm.stopPrank();
        assertEq(custody.credit(address(this)) - before, UCT / 5);
        assertEq(evidence.pendingHolds(lots[0]), 0);
        vm.expectRevert(Evidence.CaseSettled.selector);
        evidence.settleEvidence(a, lots);
    }
}

contract CommitteeWatchTest is QualityRegistryBase {
    function _initialBond(uint256) internal pure override returns (uint256) {
        return 100 * UCT;
    }

    function _fee() internal returns (uint64 id) {
        vm.prank(MULTISIG);
        id = vr.queue(VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE)));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
    }

    function _exclude() internal {
        vm.mockCall(
            address(evidence), abi.encodeCall(evidence.excluded, (uint64(2))), abi.encode(true)
        );
    }

    function _late(uint64 id) internal {
        Joiner memory j = _joinPos(100 * UCT);
        evmPkOf[j.id] = j.evmPk;
        _advance(600, 1200);
        Gate memory g = gate();
        assertEq(g.path, 2);
        assertEq(consume(sample(g)), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        _ackNext(rid);
        assertEq(vr.change(id).state, VRC.CH_ACTIVE);
        assertEq(vr.committee()[1].id, 3);
    }

    function test_overdueFeeCanBindWithUnchangedBarredRoster() public {
        uint64 id = _fee();
        _exclude();
        _advance(vr.activeModule().stallDeadline + 1, 1200);
        Gate memory g = gate();
        assertEq(g.path, 3);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        assertEq(vr.change(id).boundTo, vr.openOutput());
        assertEq(vr.output(vr.openOutput()).members.length, 4);
    }

    function test_serviceBindsFeeWithoutRemovingBarredMember() public {
        uint64 id = _fee();
        _exclude();
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        assertEq(vr.change(id).boundTo, vr.openOutput());
        assertTrue(evidence.excluded(2));
    }

    function test_stalledWithoutBindableWorkResumesService() public {
        uint64 id = _fee();
        _advance(vr.activeModule().stallDeadline + 1, 1200);
        assertEq(gate().path, 3);
        assertEq(vr.health(), VRC.STALLED);
        // Force a funded native reservation failure, not a budget shortfall.
        vm.mockCallRevert(
            address(custody), abi.encodePacked(StakeCustody.reserveNative.selector), bytes("fault")
        );
        assertEq(_vrElect(ORIGIN), VRC.ELECT_NO_CANDIDATE);
        vm.clearMockedCalls();
        _advance(599, 1200);
        assertEq(gate().path, 1);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_NOT_DUE);
        _exclude();
        _late(id);
    }

    function test_permanentAdapterFaultCannotBlockGovernance() public {
        uint64 id = _fee();
        _exclude();
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
        assertEq(consume(e), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        _advance(600, 1200);
        assertEq(gate().path, 3);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        assertEq(vr.change(id).boundTo, vr.openOutput());
        assertTrue(evidence.excluded(2));
    }
}
