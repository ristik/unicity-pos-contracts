// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {VRGovernanceFacetPos} from "../../../src/vr/pos/build/VRGovernanceFacetPos.sol";
import {CustodyStorage} from "../../../src/p85/CustodyStorage.sol";
import {ElectionStorage} from "../../../src/p85/ElectionPolicy.sol";
import {PosBase} from "../pos/PosBase.sol";
import {ValidatorRegistry} from "../../../src/vr/ValidatorRegistry.sol";
import {QualityGateFacet} from "../../../src/vr/QualityGateFacet.sol";
import {QualityQueueFacet} from "../../../src/vr/QualityQueueFacet.sol";
import {QualityActionFacet} from "../../../src/vr/QualityActionFacet.sol";
import {QualityHistoryFacet} from "../../../src/vr/QualityHistoryFacet.sol";
import {IQuality, Assessment, QualityStatus, QualityResult} from "../../../src/vr/Quality.sol";
import {
    Gate,
    Seat,
    Offer,
    Queue,
    QualityEvidence,
    QualityRow
} from "../../../src/p85/quality/QualityTypes.sol";
import {
    ElectionParams,
    Limits,
    RecordKind,
    RecoveryAckData,
    HolderRetirementData,
    BoundaryData,
    DelegationRequest
} from "../../../src/p85/P85Types.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";

abstract contract QualityRegistryBase is PosBase {
    IQuality internal constant quality = IQuality(VR_ADDR);
    address[4] internal qualityFacets;

    function _electionParams() internal pure override returns (ElectionParams memory) {
        return ElectionParams(4, 16, 16, 4, 1, 1, 600, 1200);
    }

    function _manifestLimits() internal pure override returns (Limits memory) {
        return Limits(20, 1, 4, 32);
    }

    function _vrGenesis() internal virtual override returns (ValidatorRegistry.Genesis memory g) {
        g = super._vrGenesis();
        qualityFacets = g.qualityFacets;
    }

    function _vrElect(bytes32 origin) internal override returns (uint8) {
        return _ordinary(origin);
    }
    uint256 internal genesisSize = 4;
    bool internal mixed;

    function _initialBond(uint256 i) internal view virtual override returns (uint256) {
        if (!mixed) return GENESIS_BOND;
        return i >= 14 ? 200 * UCT : 100 * UCT;
    }

    function _initialCount() internal view override returns (uint256) {
        return genesisSize;
    }

    function setUp() public override {
        mixed = vm.envOr("QUALITY_MIXED", false);
        genesisSize = vm.envOr("QUALITY_SEATS", genesisSize);
        super.setUp();
        _installEpoch(1);
    }

    function _installEpoch(uint64 epoch) internal {
        bytes[] memory keys = new bytes[](genesisSize);
        uint64[] memory votes = new uint64[](genesisSize);
        for (uint256 i; i < genesisSize; ++i) {
            keys[i] = _rootKey(i);
            votes[i] = vr.committee()[i].weight;
            evmPkOf[uint64(i + 1)] = evmPk(i);
        }
        roots.installEpoch(epoch, 1, false, 0, 1, 0, keys, votes);
        roots.prepareQuality(ORIGIN, epoch, epoch);
    }

    function gate() internal returns (Gate memory g) {
        vm.prank(SYS);
        return quality.qualityGate(ORIGIN);
    }

    function sample(Gate memory g) internal view returns (QualityEvidence memory e) {
        (,,,, Seat[] memory roster) = quality.qualityAssignment();
        e = QualityEvidence(
            ORIGIN,
            g.trHash,
            bytes32("stats"),
            g.authorizedRound,
            g.profile,
            g.rootEpoch,
            g.shardEpoch,
            g.authorizedRound - 1,
            g.acknowledgedDigest,
            g.n,
            uint16(g.n) * 8,
            0,
            new QualityRow[](g.n)
        );
        for (uint256 i; i < roster.length; ++i) {
            e.collectorWeight += roster[i].weight;
            e.rows[i] = QualityRow(e.samples, 1, 1, 1, 1, 8, 8, 0, 8, 8);
        }
    }

    function consume(QualityEvidence memory e) internal returns (uint8) {
        vm.prank(SYS);
        return quality.electWithQuality(ORIGIN, e);
    }
}

contract QualityRepairPriorityTest is QualityRegistryBase {
    constructor() {
        // F stays one on the first shrink, and the Routine budget permits
        // only one departure. Both candidates are individually feasible.
        genesisSize = 6;
    }

    function _initialBond(uint256) internal pure override returns (uint256) {
        return 100 * UCT;
    }

    function test_firstOverdueFeasibleBeatsEarlierIdAtEqualProgress() public {
        vm.startPrank(MULTISIG);
        uint64 later = vr.queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(3)));
        uint64 earlier = vr.queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        vm.stopPrank();
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(earlier);
        _advance(0, 1);
        vr.execute(later);
        assertEq(vr.change(earlier).scheduledAt, vr.change(later).scheduledAt);
        _advance(vr.activeModule().stallDeadline + 1, 1199);
        assertEq(gate().path, 3);
        assertEq(vr.health(), VRC.STALLED);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        assertEq(vr.change(earlier).state, VRC.CH_BOUND);
        assertEq(vr.change(later).state, VRC.CH_SCHEDULED);
    }
}

contract QualityRegistryTest is QualityRegistryBase {
    function _reapply(Joiner memory j) private {
        DelegationRequest memory dr;
        dr.id = j.id;
        dr.generation = 1;
        (dr.binding,, dr.delegationNonce) = election.delegation(j.id, 1);
        dr.expiry = type(uint64).max;
        bytes32 digest = election.delegationDigest(dr);
        election.admitDelegation(dr, sign(j.ownerPk, digest), sign(j.evmPk, digest));
    }

    function test_unqualifiedLotsAndRetirementDoNotConsumeApplicantPlaces() public {
        for (uint256 i = 0; i < 16; ++i) {
            Joiner memory unqualified = i % 2 == 0 ? _joinPos(1) : _joinPosX(GENESIS_BOND, true);
            assertFalse(election.isIndexed(unqualified.id));
        }
        assertEq(election.liveCount(), 4);
        vm.prank(vm.addr(ownerPk(0)));
        custody.requestRetirement(1);
        assertTrue(election.isIndexed(1));
        Joiner memory valid = _joinPos(GENESIS_BOND);
        assertTrue(election.isIndexed(valid.id));
        assertEq(quality.qualityQueue().offers.length, 5);
        vm.prank(vm.addr(valid.ownerPk));
        custody.requestRetirement(valid.id);
        assertFalse(election.isIndexed(valid.id));
        assertEq(election.liveCount(), 4);
        assertEq(custody.generationLots(valid.id, 1).length, 1);
    }

    function joinEqual() external {
        _joinPos(GENESIS_BOND);
    }

    function test_strictlyHigherBidDisplacesLatestMinimumWithoutMovingFunds() public {
        Joiner memory last;
        for (uint256 i = 0; i < 16; ++i) {
            last = _joinPos(GENESIS_BOND);
        }
        (, Offer memory original) = quality.qualityOffer(last.id);
        vm.expectRevert(ElectionStorage.IndexFull.selector);
        this.joinEqual();
        uint256 before = address(custody).balance;
        uint256 lot = custody.generationLots(last.id, 1)[0];
        Joiner memory higher = _joinPos(GENESIS_BOND + 1);
        assertEq(address(custody).balance, before + GENESIS_BOND + 1);
        assertEq(election.liveCount(), 20);
        for (uint64 i = 1; i < last.id; ++i) {
            assertTrue(election.isIndexed(i));
        }
        assertTrue(election.isIndexed(higher.id));
        assertFalse(election.isIndexed(last.id));
        (, Offer memory displaced) = quality.qualityOffer(last.id);
        assertFalse(displaced.eligible);
        assertEq(displaced.completeAt.counter, 0);
        (,,, uint128 remaining,,,, uint32 refs,,,,,) = custody.lots(lot);
        assertEq(remaining, GENESIS_BOND);
        assertEq(refs, 0);
        vm.prank(vm.addr(higher.ownerPk));
        custody.requestRetirement(higher.id);
        _reapply(last);
        (, Offer memory renewed) = quality.qualityOffer(last.id);
        assertTrue(renewed.eligible);
        assertGt(renewed.completeAt.counter, original.completeAt.counter);
        assertEq(custody.generationLots(last.id, 1)[0], lot);
    }

    function test_protectOpenAndPendingSeatsAgainstReplacement() public {
        Joiner memory j = _joinPos(GENESIS_BOND);
        evmPkOf[j.id] = j.evmPk;
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        bytes32 assignment = election.result(rid).assignmentID;
        for (uint256 i = 0; i < 15; ++i) {
            _joinPos(GENESIS_BOND + 1);
        }
        _joinPos(GENESIS_BOND + 2);
        assertTrue(election.isIndexed(j.id));
        assertFalse(election.isIndexed(20));
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        _ackRecord(rid);
        _vrApply(1);
        _joinPos(GENESIS_BOND + 3);
        assertTrue(election.isIndexed(j.id));
        assertFalse(election.isIndexed(19));
        assertEq(custody.assignmentPrincipal(assignment, j.id), GENESIS_BOND);
        _boundaryRecord(rid, false);
        _vrApplyAll();
        assertEq(vr.committee().length, 5);
        assertEq(election.liveCount(), 20);
        for (uint64 i = 1; i <= 5; ++i) {
            assertTrue(election.isIndexed(i));
        }
    }

    function test_failedLockConsumesOneAssessmentWithoutAnOutput() public {
        _joinPos(GENESIS_BOND);
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        vm.mockCallRevert(
            address(custody), abi.encodePacked(custody.reserveCandidate.selector), bytes("lock")
        );
        assertEq(consume(e), VRC.ELECT_NO_CANDIDATE);
        (bool exists, Assessment memory a,,,) = quality.lastAssessment();
        assertTrue(exists);
        assertEq(a.reason, 4);
        assertEq(a.attempt, 1);
        for (uint256 i; i < a.departures.length; ++i) {
            assertEq(a.departures[i], 0);
        }
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(vr.openOutput(), bytes32(0));
        assertEq(election.openResult(), bytes32(0));
        assertEq(quality.qualityStatus().lastAttempt.progress, election.attemptProgress());
    }

    function test_installedShardAndRootMustBothMatchBeforeRequestingEvidence() public {
        _advance(600, 1200);
        roots.prepareQuality(ORIGIN, 1, 2);
        assertEq(gate().path, 0);
        assertEq(_ordinary(ORIGIN), 0);
        _advance(1, 2);
        roots.prepareQuality(ORIGIN, 2, 1);
        assertEq(gate().path, 0);
        assertEq(_ordinary(ORIGIN), 0);
        assertEq(election.attemptCursor(), 0);
    }

    function test_publicCallerCannotPrepareOrInjectEvidence() public {
        _advance(600, 1200);
        vm.expectRevert();
        quality.qualityGate(ORIGIN);
        QualityEvidence memory e = sample(gate());
        vm.expectRevert();
        quality.electWithQuality(ORIGIN, e);
        assertFalse(quality.consumed(ORIGIN));
        assertEq(consume(e), VRC.ELECT_NO_CANDIDATE);
    }

    function test_durableGateAndProofMismatch() public {
        _advance(600, 1199);
        assertEq(gate().path, 1);
        assertFalse(quality.consumed(ORIGIN));
        assertEq(_vrElect(ORIGIN), 1);
        bytes32 firstReceipt = keccak256(abi.encode(vm.getBlockNumber(), ORIGIN));
        assertEq(roots.qualityReceipt(), firstReceipt);
        vm.expectRevert();
        _vrElect(ORIGIN);
        vm.expectRevert();
        gate();
        _advance(0, 1);
        Gate memory g = gate();
        assertTrue(g.required);
        vm.expectRevert();
        _vrElect(ORIGIN);
        QualityEvidence memory e = sample(g);
        e.trHash = 0;
        vm.expectRevert();
        consume(e);
        assertEq(vr.health(), 0);
        assertEq(roots.qualityReceipt(), firstReceipt);
        e.trHash = g.trHash;
        assertEq(consume(e), 3);
        assertEq(roots.qualityReceipt(), keccak256(abi.encode(vm.getBlockNumber(), ORIGIN)));
        assertTrue(quality.consumed(ORIGIN));
        (bool exists, Assessment memory a,,,) = quality.lastAssessment();
        assertTrue(exists);
        assertEq(a.reason, 2);
        assertEq(a.attempt, 1);
        assertEq(a.predecessor, GENESIS_ASSIGNMENT);
        assertEq(election.attemptTime(), ucTime);
        vm.expectRevert();
        consume(e);
    }

    function test_offerPositionsStakeLockAndHistory() public {
        Joiner memory first = _joinPos(GENESIS_BOND + 1);
        Joiner memory second = _joinPos(GENESIS_BOND + 1);
        (, Offer memory a) = quality.qualityOffer(first.id);
        (, Offer memory b) = quality.qualityOffer(second.id);
        assertTrue(a.eligible);
        assertEq(a.completeAt.blockNumber, b.completeAt.blockNumber);
        assertLt(a.completeAt.counter, b.completeAt.counter);
        _advance(600, 1200);
        assertEq(consume(sample(gate())), 2);
        (bool exists, Assessment memory r,, Seat[] memory old, Queue memory q) =
            quality.lastAssessment();
        assertTrue(exists);
        assertEq(old.length, 4);
        assertEq(q.offers.length, 6);
        assertEq(q.offers[4].principal, GENESIS_BOND + 1);
        assertEq(
            custody.assignmentPrincipal(election.result(r.resultId).assignmentID, first.id),
            GENESIS_BOND + 1
        );
        assertEq(election.frozenMembers(r.resultId)[4].raw, 10);
        (bool published,) = quality.qualityOutput(r.resultId);
        assertFalse(published);
        _advance(600, 1200);
        assertEq(gate().path, 0);
        assertEq(_vrElect(ORIGIN), 0);
    }

    function test_expiredNewcomerWaitsOneCompletedAssessment() public {
        Joiner memory j = _joinPos(GENESIS_BOND);
        evmPkOf[j.id] = j.evmPk;
        _advance(600, 1200);
        assertEq(consume(sample(gate())), 2);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        (bool exists, QualityResult memory r) = quality.qualityOutput(rid);
        assertTrue(exists);
        assertEq(r.authority, 1);
        assertEq(r.primary.length, 5);
        assertEq(r.recovery.length, 4);
        bytes32 snapshot = keccak256(
            abi.encode(
                keccak256("unicity.vr.snapshot.v2"),
                r.baseSnapshot,
                keccak256(abi.encode(keccak256("unicity.vr.quality-result.v1"), r))
            )
        );
        assertEq(vr.output(rid).snapshotDigest, snapshot);
        _rejectedRecord(rid, VRC.REJ_EXPIRED);
        _closedRecord(rid);
        _vrApplyAll();
        (, Offer memory a) = quality.qualityOffer(j.id);
        assertTrue(a.deferNext);
        _advance(600, 1200);
        assertEq(consume(sample(gate())), 3);
        (, a) = quality.qualityOffer(j.id);
        assertFalse(a.deferNext);
        _advance(600, 1200);
        assertEq(consume(sample(gate())), 2);
        (, QualityResult memory historical) = quality.qualityOutput(rid);
        assertEq(keccak256(abi.encode(historical)), keccak256(abi.encode(r)));
    }

    function _fillQueue() private {
        for (uint64 i = 1; i <= 32; ++i) {
            vm.prank(MULTISIG);
            if (i <= 4) {
                vr.queue(VRC.K_FORCE_REMOVE, abi.encode(mixed ? i + 4 : i));
            } else {
                vr.queue(
                    VRC.K_UPDATE_PARTITION,
                    abi.encode(
                        uint32(100 + i),
                        abi.encodePacked(uint8(0x80), uint8(100 + i)),
                        keccak256(abi.encode("extra", i)),
                        new bytes(32)
                    )
                );
            }
        }
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        for (uint64 i = 1; i <= 32; ++i) {
            vr.execute(i);
        }
        assertEq(vr.pendingChanges().length, 32);
    }

    function _coolGeneration() private {
        vm.cool(VRGovernanceFacetPos(facets[0]).VIEWS());
        _coolAll();
        for (uint256 i; i < 4; ++i) {
            vm.cool(qualityFacets[i]);
        }
    }

    function _cold(bool reject) private {
        for (uint256 i = genesisSize; i < 20; ++i) {
            Joiner memory j = _joinPos(reject ? (1_000_000_000 + i) * 100 * UCT : GENESIS_BOND);
            evmPkOf[j.id] = j.evmPk;
        }
        if (reject) {
            for (uint256 i = genesisSize; i > 0; --i) {
                vm.prank(vm.addr(ownerPk(mixed ? genesisSize - i : i - 1)));
                custody.requestRetirement(uint64(mixed ? genesisSize - i + 1 : i));
            }
        }
        _fillQueue();
        _advance(600, 1200);
        _coolGeneration();
        uint256 before = gasleft();
        Gate memory g = gate();
        uint256 gateGas = before - gasleft();
        assertTrue(g.required);
        QualityEvidence memory e = sample(g);
        if (reject) {
            for (uint256 i; i < genesisSize; ++i) {
                if (mixed ? (i < 4 || i == 15) : i < genesisSize / 2 - 1) {
                    e.rows[i].evmTurns = e.rows[i].evmSuccesses = 0;
                }
            }
        }
        _coolGeneration();
        before = gasleft();
        uint8 outcome = consume(e);
        uint256 electGas = before - gasleft();
        emit log_named_uint("cold gate gas", gateGas);
        emit log_named_uint("cold evidence entry gas", electGas);
        assertEq(vr.health(), VRC.HEALTHY);
        if (outcome == 2) {
            bytes32 rid = vr.openOutput();
            ElectionStorage.Frozen[] memory f = election.frozenMembers(rid);
            ElectionStorage.PoPInput[] memory pops = new ElectionStorage.PoPInput[](f.length);
            for (uint256 i; i < f.length; ++i) {
                uint256 pk = evmPkOf[f[i].id];
                bytes memory key = compressed(pk);
                pops[i] = ElectionStorage.PoPInput(
                    f[i].id, key, sign(pk, election.popDigest(rid, f[i].id, keccak256(key)))
                );
            }
            _coolGeneration();
            before = gasleft();
            election.submitAssignmentPoPs(rid, pops);
            uint256 proofGas = before - gasleft();
            _coolGeneration();
            before = gasleft();
            election.finalizeCandidate(rid);
            uint256 finalGas = before - gasleft();
            _coolGeneration();
            before = gasleft();
            uint8 status = vr.publish(rid);
            uint256 publishGas = before - gasleft();
            emit log_named_uint("cold possession gas", proofGas);
            emit log_named_uint("cold candidate gas", finalGas);
            emit log_named_uint("cold publication gas", publishGas);
            assertEq(status, VRC.PUB_PUBLISHED);
            _ackRecord(rid);
            _boundaryRecord(rid, false);
            _coolGeneration();
            before = gasleft();
            _vrApply(2);
            emit log_named_uint("cold ack and boundary gas", before - gasleft());
            assertEq(_state(rid), VRC.OUT_ACKNOWLEDGED);
        }
        if (!reject || mixed) assertEq(outcome, 2);
    }

    function test_coldFullQueue() public {
        _cold(false);
    }

    function test_coldRejectedTrials() public {
        _cold(true);
    }

    function test_fundingAndEvidenceErrorsEscapeContainment() public {
        _advance(600, 1200);
        Gate memory g = gate();
        QualityEvidence memory e = sample(g);
        e.rows[0].evmSuccesses = 9;
        vm.expectRevert();
        consume(e);
        e.rows[0].evmSuccesses = 8;
        vm.prank(SYS);
        (bool ok,) =
            VR_ADDR.call{gas: 8_000_000}(abi.encodeCall(IQuality.electWithQuality, (ORIGIN, e)));
        assertFalse(ok);
        assertFalse(quality.consumed(ORIGIN));
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(consume(e), 3);
    }

    function _scheduleRange(uint32 minimum) private returns (uint64 id) {
        vm.prank(MULTISIG);
        id = vr.queue(VRC.K_COMMITTEE_LIMITS, abi.encode(minimum, uint32(16), uint32(16)));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
    }

    function test_identicalNativeBoundaryRestoresRangeAfterModuleFailure() public {
        _restoreRange(false, false);
    }

    function test_identicalNativeBoundaryRestoresRangeAfterExactReturn() public {
        _restoreRange(true, false);
    }

    function _exactReturn(bytes32 first) private {
        (,,,, Seat[] memory before) = quality.qualityAssignment();
        _advance(10, 10);
        uint64 h = progress + 120;
        pushRecord(RecordKind.Closure, closureData(GENESIS_ASSIGNMENT, h, "genesis"));
        pushRecord(
            RecordKind.Closure, closureData(election.result(first).assignmentID, h, "primary")
        );
        _vrApplyAll();
        bytes32 recovered = keccak256("exact return");
        pushRecord(
            RecordKind.RecoveryAck,
            abi.encode(
                RecoveryAckData(
                    first,
                    recovered,
                    progress + 5,
                    progress + 6,
                    h,
                    progress + 7,
                    progress + 8,
                    3,
                    3
                )
            )
        );
        pushRecord(RecordKind.Boundary, abi.encode(BoundaryData(first, 2, 3, 3, 5_000, true, 0)));
        _vrApplyAll();
        assertEq(_state(first), VRC.OUT_RECOVERED);
        (bytes32 id,,,, Seat[] memory carried) = quality.qualityAssignment();
        assertEq(id, recovered);
        assertEq(custody.lastAckedAssignment(), recovered);
        assertEq(abi.encode(before), abi.encode(carried));
    }

    function test_correctiveRangeStillBindsWithCarriedExclusion() public {
        _restoreRange(false, true);
    }

    function _restoreRange(bool exactReturn, bool excluded) private {
        uint64 raised = _scheduleRange(8);
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 first = vr.openOutput();
        assertEq(_publishResult2(first), VRC.PUB_PUBLISHED);
        if (exactReturn) _exactReturn(first);
        else _ackNext(first);
        assertEq(vr.change(raised).state, VRC.CH_ACTIVE);
        assertEq(quality.qualityPolicy().minSeats, 8);
        assertEq(vr.committee().length, 4);

        if (excluded) {
            vm.store(
                address(evidence),
                keccak256(abi.encode(uint64(1), uint256(11))),
                bytes32(uint256(1))
            );
            assertTrue(evidence.excluded(1));
        }
        uint64 restore = _scheduleRange(4);
        _advance(600, 1200);
        _installEpoch(exactReturn ? 3 : 2);
        QualityEvidence memory e = sample(gate());
        vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
        assertEq(consume(e), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        _advance(1, 2);
        assertEq(gate().path, 1);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_NOT_DUE);
        _advance(599, 1198);
        assertEq(gate().path, 3);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(vr.change(restore).boundTo, rid);
        (bool published, QualityResult memory r) = quality.qualityOutput(rid);
        assertTrue(published);
        assertEq(r.authority, 2);
        assertEq(r.policy.minSeats, 8);
        if (exactReturn) {
            assertNotEq(r.primary[0].exposureDigest, r.recovery[0].exposureDigest);
            for (uint256 i; i < r.primary.length; ++i) {
                r.primary[i].exposureDigest = r.recovery[i].exposureDigest;
            }
        }
        assertEq(abi.encode(r.primary), abi.encode(r.recovery));
        _advance(10, 10);
        pushRecord(RecordKind.Ack, ackData(rid, 150 + progress, 160 + progress, 161 + progress));
        _boundaryRecord(rid, false);
        _vrApply(2);
        assertEq(_state(rid), VRC.OUT_ACKNOWLEDGED);
        assertEq(vr.change(restore).state, VRC.CH_ACTIVE);
        assertEq(quality.qualityPolicy().minSeats, 4);
        assertEq(vr.committee().length, 4);
    }

    function test_containedFaultThenNativeRepairWithoutAdapter() public {
        vm.prank(MULTISIG);
        uint64 id =
            vr.queue(VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE)));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
        assertEq(consume(e), 3);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(election.attemptCursor(), 0);
        (bool exists,,,,) = quality.lastAssessment();
        assertFalse(exists);
        vm.expectRevert();
        _vrElect(ORIGIN);
        _advance(1, 2);
        assertEq(gate().path, 1);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_NOT_DUE);
        _advance(599, 1198);
        assertEq(gate().path, 3);
        assertEq(_vrElect(ORIGIN), 2);
        (bool published, QualityResult memory r) = quality.qualityOutput(vr.openOutput());
        assertTrue(published);
        assertEq(r.authority, 2);
        assertEq(r.evidenceDigest, bytes32(0));
        assertEq(r.primary.length, 4);
        (exists,,,,) = quality.lastAssessment();
        assertFalse(exists);
    }

    function test_recoveryPreservesIncumbentPrincipalAndAttempt() public {
        Joiner memory j = _joinPos(GENESIS_BOND);
        evmPkOf[j.id] = j.evmPk;
        (,,,, Seat[] memory old) = quality.qualityAssignment();
        _advance(600, 1200);
        assertEq(consume(sample(gate())), 2);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        QualityStatus memory before = quality.qualityStatus();
        _advance(10, 10);
        bytes32 recovered = keccak256("recovered");
        pushRecord(
            RecordKind.RecoveryAck,
            abi.encode(
                RecoveryAckData(
                    rid,
                    recovered,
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
        (bytes32 id,,,, Seat[] memory seats) = quality.qualityAssignment();
        assertEq(id, recovered);
        assertEq(keccak256(abi.encode(old)), keccak256(abi.encode(seats)));
        assertEq(custody.assignmentPrincipal(id, 1), GENESIS_BOND);
        QualityStatus memory afterRecovery = quality.qualityStatus();
        assertEq(
            abi.encode(before.lastAttempt, before.lastAck),
            abi.encode(afterRecovery.lastAttempt, afterRecovery.lastAck)
        );
    }

    function test_poorServiceRequiresFreshApplicationAfterBothDeadlines() public {
        Joiner memory j = _joinPos(GENESIS_BOND);
        evmPkOf[j.id] = j.evmPk;
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        e.rows[0].evmSuccesses = 0;
        uint256 total = address(custody).balance;
        assertEq(consume(e), 2);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        (, QualityResult memory r) = quality.qualityOutput(rid);
        assertEq(r.departures[0], 4);
        _ackRecord(rid);
        _boundaryRecord(rid, false);
        _vrApplyAll();
        (, Offer memory a) = quality.qualityOffer(1);
        assertEq(a.removals, 1);
        assertFalse(a.eligible);
        assertEq(a.eligibleProgress, progress + 1200);
        assertEq(a.eligibleTime, ucTime + 2400);
        assertEq(address(custody).balance, total);
        DelegationRequest memory dr;
        dr.id = 1;
        dr.generation = 1;
        (dr.binding,, dr.delegationNonce) = election.delegation(1, 1);
        dr.expiry = type(uint64).max;
        bytes32 digest = election.delegationDigest(dr);
        bytes memory owner = sign(ownerPk(0), digest);
        bytes memory evm = sign(evmPk(0), digest);
        _advance(1200, 2399);
        vm.expectRevert();
        election.admitDelegation(dr, owner, evm);
        _advance(0, 1);
        (, a) = quality.qualityOffer(1);
        assertFalse(a.eligible);
        election.admitDelegation(dr, owner, evm);
        (, a) = quality.qualityOffer(1);
        assertTrue(a.eligible);
    }

    function test_holdDefersRequest() public {
        vm.prank(vm.addr(ownerPk(0)));
        custody.requestRetirement(1);
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        for (uint256 i; i < e.n; ++i) {
            e.rows[i].evmTurns = e.rows[i].evmSuccesses = 0;
        }
        assertEq(consume(e), 3);
        (bool exists, Assessment memory a,,, Queue memory q) = quality.lastAssessment();
        assertTrue(exists);
        assertEq(a.reason, 1);
        assertTrue(q.offers[0].exitPending && q.offers[0].eligible);
        assertGt(q.offers[0].exitAt.counter, 0);
    }
}

contract UnequalGovernedGenesisTest is QualityRegistryBase {
    constructor() {
        genesisSize = 5;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return uint256(i < 3 ? 20000 : i == 3 ? 10001 : 9999) * 100 * UCT;
    }

    function test_governedUnequalGenesis() public view {
        assertEq(address(custody).balance, 80000 * 100 * UCT);
        for (uint256 i = 0; i < 5; ++i) {
            assertEq(vr.committee()[i].weight, i < 3 ? 9999 : i == 3 ? 5000 : 4999);
            assertEq(vr.committee()[i].rawWeight, _initialBond(i) / (100 * UCT));
        }
    }
}

contract ClippedGovernedGenesisTest is QualityRegistryBase {
    constructor() {
        genesisSize = 5;
        genesisEvmEpoch = 0;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        if (i == 0) return 30000 * 100 * UCT + 17 * UCT;
        return 15000 * 100 * UCT;
    }

    function _vrGenesis() internal override returns (ValidatorRegistry.Genesis memory g) {
        g = super._vrGenesis();
        // The plan clips the first seat to one quarter of 80,000 raw units.
        // Custody independently derives both projections from the full lot.
        g.identities[0].rawWeight = 20000;
    }

    function test_clippedGenesisLotSurvivesFirstBoundaryAndRetirement() public {
        (bytes32 initial, uint64 root, uint64 shard,, Seat[] memory seats) =
            quality.qualityAssignment();
        assertEq(initial, GENESIS_ASSIGNMENT);
        assertEq(root, 1);
        assertEq(shard, 0);
        assertEq(seats.length, 5);
        for (uint256 i = 0; i < seats.length; ++i) {
            Seat memory seat = seats[i];
            assertEq(seat.id, i + 1);
            assertEq(seat.principal, _initialBond(i));
            assertEq(custody.assignmentPrincipal(initial, seat.id), _initialBond(i));
            assertEq(seat.rawWeight, i == 0 ? 20000 : 15000);
            assertEq(seat.weight, i == 0 ? 10000 : 7500);
        }

        // A minimum-weight replacement fits the routine risk budget.
        Joiner memory j = _joinPos(15000 * 100 * UCT);
        evmPkOf[j.id] = j.evmPk;
        vm.prank(vm.addr(ownerPk(0)));
        custody.requestRetirement(1);
        _advance(600, 1200);
        roots.prepareQuality(ORIGIN, 1, 0);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        _ackRecord(rid);
        pushRecord(RecordKind.Boundary, abi.encode(BoundaryData(rid, 2, 2, 1, 5000, false, 0)));
        _vrApplyAll();
        (bytes32 next, uint64 nextRoot, uint64 nextShard,,) = quality.qualityAssignment();
        assertEq(next, election.result(rid).assignmentID);
        assertEq(nextRoot, 2);
        assertEq(nextShard, 1);
        assertEq(asg(next).evmEpoch, 1);
        assertEq(custody.assignmentPrincipal(next, j.id), 15000 * 100 * UCT);

        pushRecord(RecordKind.Closure, closureData(initial, 150, "genesis"));
        _vrApplyAll();
        _anchorIfClosed(initial, "genesis");
        assertEq(custody.liveExposures(1, 1), 0);
        _advance(400, 400);
        pushRecord(
            RecordKind.HolderRetirement,
            abi.encode(HolderRetirementData(0, 1, 1, custody.exposureChain(1, 1)))
        );
        _vrApplyAll();
        _claimGenesisLot();
    }

    function _claimGenesisLot() private {
        uint256 lot = lotOf(1);
        LotV memory l = lotv(lot);
        assertEq(l.remaining, _initialBond(0));
        address wd = vm.addr(wdPk(0));
        _advance(l.holdRetirement, l.timeFloor - 1);
        vm.expectRevert(CustodyStorage.RoundGateNotMet.selector);
        matureOne(lot);
        _advance(1, 0);
        vm.expectRevert(CustodyStorage.TimeGateNotMet.selector);
        matureOne(lot);
        _advance(0, 1);
        matureOne(lot);
        assertEq(custody.credit(wd), l.remaining);
        uint256 beforeBalance = wd.balance;
        vm.prank(wd);
        custody.claim(l.remaining, wd);
        assertEq(wd.balance - beforeBalance, l.remaining);
        assertEq(custody.credit(wd), 0);
    }
}
