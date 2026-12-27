// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {QualityRegistryBase} from "./QualityRegistry.t.sol";
import {CustodyStorage} from "../../../src/p85/CustodyStorage.sol";
import {ElectionStorage} from "../../../src/p85/ElectionPolicy.sol";
import {RecordKind, HolderRetirementData, DelegationRequest} from "../../../src/p85/P85Types.sol";
import {QualityHook} from "../pos/PosBase.sol";
import {StakeCustody} from "../../../src/p85/StakeCustody.sol";
import {Evidence} from "../../../src/p85/Evidence.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {QualityResult} from "../../../src/vr/Quality.sol";
import {Offer, Gate, QualityEvidence, Seat, Queue} from "../../../src/p85/quality/QualityTypes.sol";

abstract contract CommitteeCases is QualityRegistryBase {
    constructor() {
        genesisSize = 8;
    }

    function _initialBond(uint256 i) internal view override returns (uint256) {
        return (genesisSize == 8 && i == 0 ? 200 : 100) * UCT;
    }

    function _case(uint256 index, uint64 round) internal returns (bytes32) {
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

    function _applicant() internal {
        Joiner memory j = _joinPos(100 * UCT);
        evmPkOf[j.id] = j.evmPk;
    }
}

contract CommitteeProgressTest is CommitteeCases {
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

contract BondFloorTest is CommitteeCases {
    function _bondUnit() internal pure override returns (uint128) {
        return uint128(10 * UCT);
    }

    function _checkSeats(Seat[] memory seats, bytes32 assignment) private view {
        for (uint256 i; i < seats.length; ++i) {
            uint64 id = seats[i].id;
            assertGe(coverage(id), 100 * UCT);
            assertGe(seats[i].principal, 100 * UCT);
            assertGe(custody.assignmentPrincipal(assignment, id), 100 * UCT);
        }
    }

    function _checkFloor() private view {
        (bytes32 installed,,,, Seat[] memory seats) = quality.qualityAssignment();
        _checkSeats(seats, installed);
        assertEq(quality.qualityQueue().underbonded, 0);
        bytes32 rid = vr.openOutput();
        if (rid != 0) {
            bytes32 assignment = election.result(rid).assignmentID;
            uint256 count = custody.assignmentSeatCount(assignment);
            assertGt(count, 0);
            for (uint256 i; i < count; ++i) {
                uint64 id = custody.assignmentSeat(assignment, i).binding.id;
                assertGe(coverage(id), 100 * UCT);
                assertGe(custody.assignmentPrincipal(assignment, id), 100 * UCT);
            }
        }
    }

    function _blocked(bytes32 caseId, uint256[] memory lots) private {
        vm.expectRevert(StakeCustody.PenaltyAwaitingDeparture.selector);
        evidence.settleEvidence(caseId, lots);
        assertEq(evidence.caseInfo(caseId).cursor, 0);
        assertEq(coverage(8), 100 * UCT);
        assertEq(evidence.pendingHolds(lots[0]), 1);
        _checkFloor();
    }

    function _reapply() private {
        DelegationRequest memory dr;
        dr.id = 8;
        dr.generation = 1;
        (dr.binding,, dr.delegationNonce) = election.delegation(8, 1);
        dr.expiry = type(uint64).max;
        bytes32 digest = election.delegationDigest(dr);
        bytes memory owner = sign(ownerPk(7), digest);
        bytes memory evm = sign(evmPk(7), digest);
        vm.expectRevert(ElectionStorage.UnknownIdentity.selector);
        election.admitDelegation(dr, owner, evm);
        address ownerAddress = vm.addr(ownerPk(7));
        vm.deal(ownerAddress, UCT);
        vm.prank(ownerAddress);
        vm.expectRevert(CustodyStorage.IdentityExcluded.selector);
        custody.bond{value: UCT}(8);
        (, Offer memory offer,) = quality.qualityOffer(8);
        assertEq(offer.principal, 99 * UCT);
        assertFalse(offer.eligible);
        assertFalse(quality.isIndexed(8));
        Queue memory q = quality.qualityQueue();
        for (uint256 i; i < q.offers.length; ++i) {
            assertTrue(q.offers[i].id != 8);
        }
        _checkFloor();
    }

    function test_penaltyWaitsForDepartureAndRetirementReleasesRemainder() public {
        bytes32 original = custody.lastAckedAssignment();
        uint256[] memory lots = custody.generationLots(8, 1);
        uint256 lot = lots[0];
        address wd = vm.addr(wdPk(7));
        _checkFloor();
        bytes32 caseId = _case(7, 10);
        _blocked(caseId, lots);
        vm.prank(vm.addr(ownerPk(7)));
        custody.requestRetirement(8);
        vm.expectRevert(CustodyStorage.LotStillReferenced.selector);
        matureOne(lot);
        vm.prank(wd);
        vm.expectRevert(CustodyStorage.InsufficientCredit.selector);
        custody.claim(UCT, wd);
        _blocked(caseId, lots);

        _applicant();
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        _blocked(caseId, lots);
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        _blocked(caseId, lots);
        _ackRecord(rid);
        _vrApply(1);
        assertEq(custody.assignmentPrincipal(custody.lastAckedAssignment(), 8), 0);
        // Ack stages the new assignment. Boundary installs its committee.
        (,,,, Seat[] memory outgoing) = quality.qualityAssignment();
        _checkSeats(outgoing, original);
        _boundaryRecord(rid, false);
        _vrApplyAll();
        _checkFloor();
        assertEq(evidence.settleEvidence(caseId, lots), UCT);
        assertEq(coverage(8), 99 * UCT);
        assertEq(evidence.pendingHolds(lot), 0);
        _checkFloor();
        _reapply();

        pushRecord(RecordKind.Closure, closureData(original, 150, "genesis"));
        _vrApplyAll();
        _anchorIfClosed(original, "genesis");
        _advance(400, 400);
        pushRecord(
            RecordKind.HolderRetirement,
            abi.encode(HolderRetirementData(0, 8, 1, custody.exposureChain(8, 1)))
        );
        _vrApplyAll();
        _checkFloor();
        LotV memory l = lotv(lot);
        _advance(l.holdRetirement + 1, l.timeFloor + 1);
        matureOne(lot);
        assertEq(custody.credit(wd), 99 * UCT);
        assertEq(coverage(8), 0);
        _checkFloor();
        vm.prank(wd);
        custody.claim(99 * UCT, wd);
        assertEq(custody.credit(wd), 0);
        _checkFloor();
    }

    function test_settlementAfterAckWaitsForBoundaryBeforeAnotherElection() public {
        uint256[] memory lots = custody.generationLots(8, 1);
        bytes32 caseId = _case(7, 10);
        _applicant();
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        _blocked(caseId, lots);
        _ackRecord(rid);
        _vrApply(1);
        assertEq(vr.pendingPair(), rid);
        assertEq(custody.assignmentPrincipal(custody.lastAckedAssignment(), 8), 0);
        assertEq(evidence.settleEvidence(caseId, lots), UCT);
        assertEq(coverage(8), 99 * UCT);
        (,,,, Seat[] memory outgoing) = quality.qualityAssignment();
        assertEq(outgoing[7].id, 8);
        assertFalse(quality.qualityStatus().acknowledged);
        _advance(600, 1200);
        assertEq(gate().path, 0);
        _boundaryRecord(rid, false);
        _vrApplyAll();
        assertEq(vr.pendingPair(), bytes32(0));
        _checkFloor();
        (,,,, Seat[] memory installed) = quality.qualityAssignment();
        for (uint256 i; i < installed.length; ++i) {
            assertTrue(installed[i].id != 8);
        }
    }

    function test_reservedIncumbentKeepsItsBond() public {
        _applicant();
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(custody.assignmentPrincipal(election.result(rid).assignmentID, 8), 100 * UCT);
        uint256[] memory lots = custody.generationLots(8, 1);
        bytes32 caseId = _case(7, 610);
        _blocked(caseId, lots);
        assertTrue(election.publication(rid).lost);
        assertEq(coverage(8), 100 * UCT);
    }

    function test_shortApplicationDoesNotEnterTheQueue() public {
        Joiner memory j = _joinPos(99 * UCT);
        (, Offer memory a,) = quality.qualityOffer(j.id);
        assertEq(a.principal, 99 * UCT);
        assertFalse(a.eligible);
        assertFalse(quality.isIndexed(j.id));
        assertEq(quality.qualityQueue().offers.length, genesisSize);
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_NO_CANDIDATE);
        _checkFloor();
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
