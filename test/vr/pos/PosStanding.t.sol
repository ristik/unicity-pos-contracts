// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {IQuality, QualityResult} from "../../../src/vr/Quality.sol";
import {Gate, QualityRow, QualityEvidence, Offer} from "../../../src/p85/quality/QualityTypes.sol";
import {PosBase} from "./PosBase.sol";
import {console2} from "forge-std/console2.sol";
import {NodeIdText} from "../NodeIdText.sol";
import {StandingConsent} from "../../../src/vr/StandingConsent.sol";
import {VRStandingFacet} from "../../../src/vr/VRStandingFacet.sol";
import {ValidatorRegistry} from "../../../src/vr/ValidatorRegistry.sol";
import {VRLayout} from "../../../src/vr/VRLayout.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {VRCodec} from "../../../src/vr/VRCodec.sol";
import {VRNativeCustody} from "../../../src/vr/VRNativeCustody.sol";
import {OutputView, Registration} from "../../../src/vr/VRTypes.sol";
import {ElectionStorage} from "../../../src/p85/ElectionPolicy.sol";
import {GovernanceParams} from "../../../src/p85/GovernanceParams.sol";
import {
    Delegation,
    DelegationRequest,
    ElectionParams,
    Policy,
    Limits,
    RecordKind
} from "../../../src/p85/P85Types.sol";

abstract contract PosStandingFixture is PosBase {
    address internal standingFacet;
    address[4] internal qualityFacets;

    function _genesisPeers(uint256 i, bool root) private pure returns (string memory) {
        if (root) {
            string[4] memory rootPeers = [
                "16Uiu2HAkytCBrBwZV1qAN6W62mrEvmXmFykkqdDUdZmboyuqxWjf",
                "16Uiu2HAkwfYpSnrKPxGaL9mXuiAJkXK3zCvLL1BWzbpGg3u6zweS",
                "16Uiu2HAm3Q1sD7vA4roucBzvFfUEEL7RbLnD1AUZSNoBQFF2pQrw",
                "16Uiu2HAm8RGxSTAvdAyLSco3o8cNXBxiY6858PJGmFQhn8tikxsN"
            ];
            return rootPeers[i];
        }
        string[4] memory evmPeers = [
            "16Uiu2HAmA8SWDDdGsLAYjDE9LnQrf5q4qcP1seoqeh3PgkhHCrKf",
            "16Uiu2HAm8yRC8yfrysqacwzSLwYmNPk9wsgqMnFjCiDwF9zecKyL",
            "16Uiu2HAmFP1ChrqMHXRHMPRdmkEwURE7CAgFFw9PoaudGnhFCJXG",
            "16Uiu2HAm5qvjVVmk5251HqkNwW7MV5rKPvEoCbsnSGwCkPViJPUY"
        ];
        return evmPeers[i];
    }

    function nodeWord(string memory prefix, uint256 i) internal pure override returns (bytes32) {
        return keccak256(bytes(_genesisPeers(i, keccak256(bytes(prefix)) == keccak256("root-"))));
    }

    function _domain() internal view returns (StandingConsent.Deployment memory) {
        return StandingConsent.Deployment(
            _rootNetwork(),
            _rootGenesis(),
            NETWORK,
            block.chainid,
            VR_ADDR,
            address(custody),
            address(election)
        );
    }

    function _vrGenesis() internal override returns (ValidatorRegistry.Genesis memory g) {
        g = super._vrGenesis();
        qualityFacets = g.qualityFacets;
        standingFacet = address(new VRStandingFacet());
        g.standingFacet = standingFacet;
        g.rootNetwork = _rootNetwork();
        g.rootGenesis = _rootGenesis();
        g.custody = address(custody);
        g.election = address(election);
        for (uint256 i = 0; i < g.identities.length; ++i) {
            ValidatorRegistry.GenesisIdentity memory identity = g.identities[i];
            identity.binding.rootNodeID = _genesisPeers(i, true);
            identity.binding.evmNodeID = _genesisPeers(i, false);
            StandingConsent.Offer memory offer =
                StandingConsent.Offer(identity.owner, gid(i), 1, 1, 0, StandingConsent.ENROLL);
            bytes32 message = StandingConsent.digest(_domain(), offer, identity.binding);
            identity.standingOwnerProof = sign(ownerPk(i), message);
            identity.standingProofs.root = sign(rootPk(i), message);
            identity.standingProofs.evm = sign(evmPk(i), message);
            g.identities[i] = identity;
        }
    }

    function _allocateAndOffer(uint256 ownerKey, uint256 rootKey, uint256 evmKey)
        internal
        returns (uint64 id, Registration memory r)
    {
        VRStandingFacet standing = VRStandingFacet(VR_ADDR);
        address owner = vm.addr(ownerKey);
        bytes memory root = compressed(rootKey);
        bytes memory evm = compressed(evmKey);
        r = Registration(
            NodeIdText.encode(abi.encodePacked(hex"002508021221", root)),
            root,
            NodeIdText.encode(abi.encodePacked(hex"002508021221", evm)),
            evm,
            owner,
            0
        );
        vm.startPrank(owner);
        id = standing.allocateStandingId(0);
        StandingConsent.Offer memory offer =
            StandingConsent.Offer(owner, id, 1, 1, 0, StandingConsent.ENROLL);
        bytes32 message = StandingConsent.digest(_domain(), offer, r);
        StandingConsent.Proofs memory proofs;
        proofs.root = sign(rootKey, message);
        proofs.evm = sign(evmKey, message);
        standing.offerStandingBinding(id, 1, r, proofs);
        vm.stopPrank();
    }
}

contract PosStandingTest is PosStandingFixture {
    function test_electionPublishesInOneStepWithNoParticipantMessages() public {
        bytes32 rid = _electFromStake();
        OutputView memory out = vr.output(rid);
        assertEq(out.state, VRC.OUT_PUBLISHED);
        assertEq(out.members.length, 4);
        ElectionStorage.Publication memory p = election.publication(rid);
        assertTrue(p.published);
        assertEq(p.popCount, 0);
        assertNotEq(p.primaryHash, bytes32(0));
        bytes32 rosterSlot = keccak256(abi.encode(rid, uint256(VRC.NAMESPACE) + 61));
        assertEq(p.popSetDigest, vm.load(VR_ADDR, rosterSlot));

        vm.prank(vm.addr(ownerPk(3)));
        custody.requestRetirement(gid(3));
        assertFalse(
            election.reconcileCandidate(rid), "later retirement keeps reserved lot coverage"
        );
        assertEq(vr.output(rid).state, VRC.OUT_PUBLISHED);
        VRLayout.ConsentState memory state = VRStandingFacet(VR_ADDR).standingState(gid(3));
        assertLe(state.firstEligible, state.current, "exit keeps incumbent consent");
    }

    function test_seatedMemberCannotOpenAnotherLot() public {
        vm.deal(vm.addr(ownerPk(0)), 100 * UCT);
        vm.prank(vm.addr(ownerPk(0)));
        vm.expectRevert(abi.encodeWithSignature("LotCapacity()"));
        custody.bond{value: 100 * UCT}(gid(0));
    }

    function test_custodyRegistrationUsesTheIdsAllocatedInVR() public {
        uint256 ownerA = 0x7842;
        uint256 ownerB = 0x8953;
        (uint64 a, Registration memory bindingA) = _allocateAndOffer(ownerA, 0x1234, 0x4321);
        (uint64 b, Registration memory bindingB) = _allocateAndOffer(ownerB, 0x5678, 0x9876);
        assertLt(a, b);
        vm.prank(vm.addr(ownerB));
        custody.registerStanding(b, bindingB.rootKey, vm.addr(ownerB));
        vm.prank(vm.addr(ownerA));
        custody.registerStanding(a, bindingA.rootKey, vm.addr(ownerA));
        (address custodyA,,,,,,,,) = custody.positions(a);
        (address custodyB,,,,,,,,) = custody.positions(b);
        assertEq(custodyA, vm.addr(ownerA));
        assertEq(custodyB, vm.addr(ownerB));
    }
}

contract PosStandingCompactTest is PosStandingFixture {
    function _advance(uint64 dp, uint64 dt) internal override {
        progress += dp;
        ucTime += dt;
        roots.setClock(progress, ucTime);
        vm.roll(vm.getBlockNumber() + 1);
    }

    function _manifestLimits() internal pure override returns (Limits memory) {
        return Limits(20, 1, 4, 32);
    }

    function _electionParams() internal pure override returns (ElectionParams memory) {
        return ElectionParams(4, 16, 16, 4, 1, 1, 200, 400);
    }

    function _fillIndex() private {
        _fillIndex(false);
    }

    function _fillIndex(bool allowShrink) private {
        for (uint256 i; i < 12; ++i) {
            // With the voting ceiling, keep F at 9 across removal (30 votes to 29).
            uint256 units = allowShrink && i >= 10 ? 1 : 10;
            _bondAndDelegate(i, units * 100 * UCT);
            bytes32 old = custody.lastAckedAssignment();
            bytes32 rid = _electFromStake();
            assertEq(vr.output(rid).state, VRC.OUT_PUBLISHED);
            _ackNext(rid);
            pushRecord(RecordKind.Closure, closureData(old, lastH, "previous"));
            _vrApplyAll();
        }
        assertEq(vr.committee().length, 16);
        for (uint256 i = 12; i < 16; ++i) {
            _bondAndDelegate(i, 1_100 * UCT);
        }
        assertEq(election.liveCount(), 20);
    }

    function _resume(bool changed) private {
        VRStandingFacet standing = VRStandingFacet(VR_ADDR);
        uint64 id = gid(0);
        uint256 key = changed ? 0xb151 : evmPk(0);
        bytes memory evm = compressed(key);
        address owner = vm.addr(ownerPk(0));
        VRLayout.ConsentState memory state = standing.standingState(id);
        assertGt(state.firstEligible, state.version);
        Registration memory r = Registration(
            NodeIdText.encode(abi.encodePacked(hex"002508021221", compressed(rootPk(0)))),
            compressed(rootPk(0)),
            NodeIdText.encode(abi.encodePacked(hex"002508021221", evm)),
            evm,
            vm.addr(payeePk(0)),
            state.nonce
        );
        bytes32 digest = StandingConsent.digest(
            _domain(),
            StandingConsent.Offer(owner, id, 1, 2, state.nonce, StandingConsent.RESUME),
            r
        );
        StandingConsent.Proofs memory proofs;
        proofs.root = sign(rootPk(0), digest);
        proofs.evm = sign(key, digest);
        vm.prank(owner);
        standing.offerStandingBinding(id, 1, r, proofs);
        VRLayout.ConsentOffer memory prior = standing.standingOffer(id, 1);
        VRLayout.ConsentOffer memory next = standing.standingOffer(id, 2);
        assertEq(prior.bindingRef == next.bindingRef, !changed);
        (uint64 expired,) = standing.liveStandingConsent(id, 1, prior.bindingRef, false);
        assertEq(expired, 0);
        (uint64 wrong,) = standing.liveStandingConsent(id, 2, next.bindingRef, true);
        assertEq(wrong, 0);
        DelegationRequest memory request;
        request.id = id;
        request.generation = 1;
        (,, request.delegationNonce) = election.delegation(id, 1);
        request.binding = Delegation(
            keccak256(bytes(r.rootNodeID)), r.rootKey, keccak256(bytes(r.evmNodeID)), evm, r.payee
        );
        request.expiry = type(uint64).max;
        digest = election.delegationDigest(request);
        election.admitDelegation(request, sign(ownerPk(0), digest), sign(key, digest));
        (, Offer memory offer,) = IQuality(VR_ADDR).qualityOffer(id);
        assertTrue(election.isIndexed(id) && offer.eligible);
        assertEq(offer.consentDigest, next.digest);
        assertNotEq(offer.consentDigest, prior.digest);
    }

    function _ordinaryReturn(bool changed) private {
        IQuality quality = IQuality(VR_ADDR);
        _bondAndDelegate(0, GENESIS_BOND);
        _advance(200, 400);
        bytes[] memory keys = new bytes[](4);
        uint64[] memory votes = new uint64[](4);
        for (uint256 i; i < 4; ++i) {
            keys[i] = _rootKey(i);
            votes[i] = vr.committee()[i].weight;
        }
        roots.installEpoch(1, 1, false, 0, 1, 0, keys, votes);
        roots.prepareQuality(ORIGIN, 1, 1);
        vm.prank(SYS);
        Gate memory g = quality.qualityGate(ORIGIN);
        QualityEvidence memory e = QualityEvidence(
            ORIGIN,
            g.trHash,
            bytes32("stats"),
            g.authorizedRound,
            g.profile,
            1,
            1,
            g.authorizedRound - 1,
            g.acknowledgedDigest,
            4,
            32,
            8,
            0,
            new QualityRow[](4)
        );
        for (uint256 i; i < 4; ++i) {
            e.rows[i] = QualityRow(32, 1, 1, 1, 1, 8, 8, 0, 8, 8);
        }
        e.rows[0].evmSuccesses = 0;
        vm.prank(SYS);
        assertEq(quality.electWithQuality(ORIGIN, e), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        (, QualityResult memory result) = quality.qualityOutput(rid);
        assertEq(result.departures[0], 4);
        _ackNext(rid);
        assertEq(vr.committee()[0].id, 2);
        (uint16 moved, uint16 prior,) = quality.selectionChanges();
        assertEq(moved, 15); // [1,2,3,4] became [2,3,4,5]
        assertEq(prior, 0);
        (, Offer memory a,) = quality.qualityOffer(1);
        assertFalse(a.eligible);
        assertFalse(election.isIndexed(1));
        assertEq(a.removals, 1);
        assertEq(a.eligibleProgress, progress + 400);
        assertEq(a.eligibleTime, ucTime + 800);
        _topUp(1, GENESIS_BOND, UCT);
        (, Offer memory raised,) = quality.qualityOffer(1);
        assertEq(raised.principal, GENESIS_BOND + UCT);
        assertFalse(raised.eligible);
        assertEq(raised.eligibleProgress, a.eligibleProgress);
        assertEq(raised.eligibleTime, a.eligibleTime);
        _advance(400, 800);
        (, a,) = quality.qualityOffer(1);
        assertFalse(a.eligible);
        _resume(changed);
        rid = _electFromStake();
        _ackNext(rid);
        assertEq(vr.committee()[0].id, 1);
        VRLayout.ConsentState memory state = VRStandingFacet(VR_ADDR).standingState(1);
        assertEq(state.current, 2);
        assertEq(state.staged, 0);
    }

    function test_removedMemberReturnsWithIdenticalKeys() public {
        _ordinaryReturn(false);
    }

    function test_removedMemberReturnsWithNewEvmKey() public {
        _ordinaryReturn(true);
    }

    function test_sameBindingPauseAndResume() public {
        VRStandingFacet standing = VRStandingFacet(VR_ADDR);
        vm.prank(vm.addr(ownerPk(0)));
        standing.pauseStandingBinding(1, 1, "");
        (, Offer memory a,) = IQuality(VR_ADDR).qualityOffer(1);
        assertFalse(a.eligible);
        _resume(false);
        vm.prank(vm.addr(ownerPk(0)));
        standing.pauseStandingBinding(1, 2, "");
        (, a,) = IQuality(VR_ADDR).qualityOffer(1);
        assertFalse(a.eligible);
    }

    function test_pausedIncumbentsUseInstalledConsentOnlyUntilTheirTurn() public {
        for (uint256 i = 0; i < 2; ++i) {
            vm.prank(vm.addr(ownerPk(i)));
            VRStandingFacet(VR_ADDR).pauseStandingBinding(gid(i), 1, "");
        }
        _bondAndDelegate(0, GENESIS_BOND);
        bytes32 rid = _electFromStake();
        assertEq(vr.output(rid).state, VRC.OUT_PUBLISHED);
        _ackNext(rid);
        assertEq(vr.committee()[0].id, 2);
        assertEq(vr.committee()[0].weight, 2);
        assertFalse(election.isIndexed(1));
        _bondAndDelegate(1, GENESIS_BOND);
        rid = _electFromStake();
        _ackNext(rid);
        assertEq(vr.committee()[0].id, 3);
        assertFalse(election.isIndexed(2));
    }

    function test_stagedRebindingWaitsBehindPausedDeparture() public {
        VRStandingFacet standing = VRStandingFacet(VR_ADDR);
        uint64 id = gid(1);
        uint256 nextKey = 0xa151;
        bytes memory evm = compressed(nextKey);
        address owner = vm.addr(ownerPk(1));
        Registration memory r = Registration(
            NodeIdText.encode(abi.encodePacked(hex"002508021221", compressed(rootPk(1)))),
            compressed(rootPk(1)),
            NodeIdText.encode(abi.encodePacked(hex"002508021221", evm)),
            evm,
            owner,
            1
        );
        bytes32 digest = StandingConsent.digest(
            _domain(), StandingConsent.Offer(owner, id, 1, 2, 1, StandingConsent.REPLACE), r
        );
        StandingConsent.Proofs memory proofs;
        proofs.root = sign(rootPk(1), digest);
        proofs.evm = sign(nextKey, digest);
        vm.prank(owner);
        standing.offerStandingBinding(id, 1, r, proofs);
        DelegationRequest memory request;
        request.id = id;
        request.generation = 1;
        (,, request.delegationNonce) = election.delegation(id, 1);
        request.binding = Delegation(
            keccak256(bytes(r.rootNodeID)),
            r.rootKey,
            keccak256(bytes(r.evmNodeID)),
            r.evmKey,
            r.payee
        );
        request.expiry = type(uint64).max;
        digest = election.delegationDigest(request);
        election.admitDelegation(request, sign(ownerPk(1), digest), sign(nextKey, digest));
        vm.prank(vm.addr(ownerPk(0)));
        standing.pauseStandingBinding(gid(0), 1, "");
        _bondAndDelegate(0, GENESIS_BOND);
        bytes32 rid = _electFromStake();
        assertEq(vr.output(rid).state, VRC.OUT_PUBLISHED);
        _ackNext(rid);
        assertEq(vr.committee()[0].id, id);
        assertEq(standing.standingState(id).current, 1);
        assertEq(standing.standingState(id).staged, 2);
    }

    function test_pausingUnseatedConsentReleasesOnlyThePlace() public {
        _bondAndDelegate(0, GENESIS_BOND);
        assertTrue(election.isIndexed(5));
        uint256 before = address(custody).balance;
        vm.prank(vm.addr(0x8000));
        VRStandingFacet(VR_ADDR).pauseStandingBinding(5, 1, "");
        assertFalse(election.isIndexed(5));
        assertEq(election.liveCount(), 4);
        assertEq(address(custody).balance, before);
        assertEq(custody.generationLots(5, 1).length, 1);
    }

    function _topUp(uint64 id, uint256 expected, uint256 amount) private {
        (address owner,,,,,,,,) = custody.positions(id);
        vm.deal(owner, amount);
        vm.prank(owner);
        custody.topUp{value: amount}(id, 1, expected);
    }

    function test_fullIndexTopUpRepricesAndRollsBackOnTie() public {
        _fillIndex();
        IQuality quality = IQuality(VR_ADDR);
        (, Offer memory first,) = quality.qualityOffer(17);
        for (uint64 id = 17; id < 20; ++id) {
            _topUp(id, 1_100 * UCT, 100 * UCT);
        }
        (, Offer memory raised,) = quality.qualityOffer(17);
        assertGt(raised.completeAt.counter, first.completeAt.counter);
        assertNotEq(raised.lotsDigest, first.lotsDigest);
        assertEq(raised.consentDigest, first.consentDigest);
        _bondAndDelegate(16, 1_200 * UCT);
        assertFalse(election.isIndexed(20));
        uint256 before = address(custody).balance;
        uint256 free = custody.totalFree();
        (address owner,,,,,,,,) = custody.positions(20);
        vm.deal(owner, 101 * UCT);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSignature("IndexFull()"));
        custody.topUp{value: 100 * UCT}(20, 1, 1_100 * UCT);
        assertEq(address(custody).balance, before);
        assertEq(custody.totalFree(), free);
        assertEq(coverage(20), 1_100 * UCT);
        assertFalse(election.isIndexed(20));
        vm.cool(custody.IDENTITY_IMPL());
        vm.cool(standingFacet);
        for (uint256 i; i < qualityFacets.length; ++i) {
            vm.cool(qualityFacets[i]);
        }
        _coolAll();
        vm.prank(owner);
        uint256 start = gasleft();
        custody.topUp{value: 101 * UCT}(20, 1, 1_100 * UCT);
        emit log_named_uint("top up and re-enter at 16 seats and 20 offers", start - gasleft());
        assertTrue(election.isIndexed(20));
        assertFalse(election.isIndexed(21), "latest tied minimum");
        assertEq(election.liveCount(), 20);
        assertEq(custody.totalFree(), free + 101 * UCT);
        assertConserved();
    }

    function test_reservedApplicantKeepsItsPlaceAndFrozenBid() public {
        for (uint256 i; i < 16; ++i) {
            _bondAndDelegate(i, GENESIS_BOND);
        }
        bytes32 rid = _electFromStake();
        IQuality quality = IQuality(VR_ADDR);
        (, QualityResult memory r) = quality.qualityOutput(rid);
        assertEq(r.primary[4].id, 5);
        _topUp(5, GENESIS_BOND, UCT);
        for (uint64 id = 6; id <= 20; ++id) {
            _topUp(id, GENESIS_BOND, 2 * UCT);
        }
        _bondAndDelegate(16, GENESIS_BOND + 3 * UCT);
        assertTrue(election.isIndexed(5));
        assertFalse(election.isIndexed(20));
        (, Offer memory a,) = quality.qualityOffer(5);
        assertEq(a.principal, GENESIS_BOND + UCT);
        (, QualityResult memory frozen) = quality.qualityOutput(rid);
        assertEq(keccak256(abi.encode(frozen)), keccak256(abi.encode(r)));
        _ackNext(rid);
        assertEq(custody.assignmentPrincipal(custody.lastAckedAssignment(), 5), GENESIS_BOND);
    }

    function test_oneWeiAboveInstalledDoesNotBlockScheduledNativeRepair() public {
        // Use the governed minimum to exercise the exact one-wei difference.
        GovernanceParams gov = factory.POLICY();
        Policy memory p = gov.policy();
        p.minTopUp = 1;
        vm.startPrank(MULTISIG);
        uint64 nonce = gov.queue(p, DEFAULT_REWARD_RATE, gov.currentPolicyHash(), gov.nextNonce());
        vm.stopPrank();
        _advance(2_000, 3_600);
        gov.execute(nonce);
        _queueBoundary(VRC.K_COMMITTEE_LIMITS, abi.encode(uint32(5), uint32(16), uint32(16)));
        _ackNext(_electFromStake());
        assertEq(vr.config().nMin, 5);
        assertEq(vr.committee().length, 4);
        _topUp(1, GENESIS_BOND, 1);
        assertEq(coverage(1), GENESIS_BOND + 1);
        bytes32 installed = custody.lastAckedAssignment();
        uint64 fee = _queueBoundary(
            VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE))
        );
        vm.etch(ADAPTER, hex"60006000fd");
        _vrElect(ORIGIN);
        assertEq(vr.health(), VRC.FAULTED);
        _advance(200, 400);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        bytes32 rid = _checkNativeReservation(installed, 4);
        assertEq(vr.output(rid).changes[0], fee);
        (, QualityResult memory r) = IQuality(VR_ADDR).qualityOutput(rid);
        assertEq(r.primary[0].principal, GENESIS_BOND);
        assertEq(r.primary[0].weight, r.recovery[0].weight);
        _advance(10, 10);
        pushRecord(RecordKind.Ack, ackData(rid, 150 + progress, 160 + progress, 161 + progress));
        _boundaryRecord(rid, false);
        _applyHookPrefix();
        _checkResolved(rid);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(vr.change(fee).state, VRC.CH_ACTIVE);
        assertEq(custody.assignmentPrincipal(custody.lastAckedAssignment(), 1), GENESIS_BOND);
        assertEq(vr.pendingChanges().length, 0);
    }

    function test_coldStandingElectionWithSixteenSeatsAndFullIndex() public {
        _fillIndex();
        _topUp(1, GENESIS_BOND, UCT);
        _advance(300, 500);
        _coolAll();
        vm.cool(standingFacet);
        uint256 before = gasleft();
        uint8 outcome = _vrElect(ORIGIN);
        emit log_named_uint(
            "sixteen-seat standing election, full live index, VR hook gas", before - gasleft()
        );
        assertEq(outcome, VRC.ELECT_RESERVED);
        bytes32 next = vr.openOutput();
        assertEq(vr.output(next).members.length, 16);
        assertTrue(election.publication(next).published);
        assertEq(election.publication(next).popCount, 0);
    }

    function test_faultedAdapterNativeRemovalReservesAndResolves() public {
        _fillIndex(true);
        uint64 removed = 16;
        // A pending exit keeps the already-installed seat's consent valid.
        vm.prank(vm.addr(ownerPk(1)));
        custody.requestRetirement(gid(1));

        bytes32 ordinary = _electFromStake();
        uint64 force = _queueBoundary(VRC.K_FORCE_REMOVE, abi.encode(removed));
        bytes32 incumbent = custody.lastAckedAssignment();
        _closedRecord(ordinary);
        _coolAll();
        vm.etch(ADAPTER, hex"60006000fd");
        vm.etch(address(election), hex"60006000fd");
        // Apply the VR prefix with insufficient gas for the holder. The first unprocessed
        // custody record closes a real ordinary reservation and its policy callback reverts.
        vm.prank(SYS);
        (bool applied,) = VR_ADDR.call{gas: 1_000_000}(abi.encodeCall(vr.applyRootRecords, (1)));
        assertTrue(applied);
        assertEq(vr.output(ordinary).state, VRC.OUT_CLOSED);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(vr.recordCursor() + 1, roots.recordCount());
        assertEq(vr.recordCursor(), custody.recordCursor());
        _dumpNativeHook("catchup");

        // Reference transitions for the paired ureth test. A hook caller decides whether
        // to apply any records using the public cursor, exactly as ureth does.
        _applyHookPrefix();
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        bytes32 result = _checkNativeReservation(incumbent, 15);
        assertEq(vr.change(force).state, VRC.CH_BOUND);
        OutputView memory out = vr.output(result);
        for (uint256 i; i < out.members.length; ++i) {
            assertNotEq(out.members[i].id, removed);
        }

        _advance(10, 10);
        lastH = 150 + progress;
        pushRecord(RecordKind.Ack, ackData(result, lastH, 160 + progress, 161 + progress));
        _boundaryRecord(result, false);
        pushRecord(RecordKind.Closure, closureData(incumbent, lastH, "native predecessor"));
        // Unowned closures complete the H=16 prefix after the three state-changing records.
        for (uint256 i; i < 13; ++i) {
            pushRecord(RecordKind.Closure, closureData(bytes32(i + 1), lastH, "foreign"));
        }
        _dumpNativeHook("ack");
        _applyHookPrefix();
        _checkResolved(result);
        assertEq(vr.change(force).state, VRC.CH_ACTIVE);
        assertEq(vr.committee().length, 15);
        assertEq(
            custody.lastAckedAssignment(),
            keccak256(abi.encode(VRNativeCustody.ASSIGNMENT_DOMAIN, result))
        );
    }

    function test_fullRosterNativeHook() public {
        _fillIndex();
        _queueBoundary(VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE)));
        vm.etch(ADAPTER, hex"60006000fd");
        _vrElect(ORIGIN);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(vr.openOutput(), bytes32(0));
        _advance(200, 400);
        _dumpNativeHook("full-roster");
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        _checkNativeReservation(custody.lastAckedAssignment(), 16);
    }

    /// @dev The registry counts its own results from 0. The registry does not look at the time: past its lifetime a result
    /// stays open until the root, which checks the expiry, writes OutputRejected and SessionClosed. These two records end
    /// the first repair in the registry and in custody and free its scheduled work. The election of the same block then
    /// reserves a second repair under attempt 1, which is acknowledged like any other result.
    function test_expiredFirstNativeRepairIsFollowedByAttemptOne() public {
        uint64 fee = _queueBoundary(
            VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE))
        );
        vm.etch(ADAPTER, hex"60006000fd");
        _vrElect(ORIGIN);
        _advance(200, 400);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        bytes32 first = vr.openOutput();
        bytes32 incumbent = custody.lastAckedAssignment();
        assertEq(vr.output(first).attempt, 0);
        assertEq(vr.change(fee).state, VRC.CH_BOUND);

        // The lifetime alone changes nothing.
        _advance(VRC.LIFETIME, 400);
        _vrElect(ORIGIN);
        assertEq(vr.openOutput(), first);
        assertEq(vr.output(first).state, VRC.OUT_PUBLISHED);
        assertEq(vr.change(fee).state, VRC.CH_BOUND);

        _advance(1, 1);
        _rejectedRecord(first, VRC.REJ_EXPIRED);
        _closedRecord(first);
        _vrApply(1);
        assertEq(vr.output(first).state, VRC.OUT_REJECTED);
        assertEq(vr.openOutput(), first);
        _vrApply(1);
        assertEq(vr.output(first).state, VRC.OUT_CLOSED);
        assertEq(vr.openOutput(), bytes32(0));
        assertEq(vr.change(fee).state, VRC.CH_SCHEDULED);
        assertEq(vr.recordCursor(), roots.recordCount());
        assertEq(custody.recordCursor(), roots.recordCount());
        assertEq(custody.lastAckedAssignment(), incumbent);

        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        bytes32 second = vr.openOutput();
        assertNotEq(second, first);
        OutputView memory out = vr.output(second);
        assertTrue(out.native);
        assertEq(out.attempt, 1);
        assertEq(vr.change(fee).state, VRC.CH_BOUND);
        (bool exists, QualityResult memory r) = IQuality(VR_ADDR).qualityOutput(second);
        assertTrue(exists);
        assertEq(r.attempt, 1);
        assertEq(r.authority, 2);

        _advance(10, 10);
        lastH = 150 + progress;
        pushRecord(RecordKind.Ack, ackData(second, lastH, 160 + progress, 161 + progress));
        _boundaryRecord(second, false);
        pushRecord(RecordKind.Closure, closureData(incumbent, lastH, "native predecessor"));
        _applyHookPrefix();
        _checkResolved(second);
        assertEq(vr.change(fee).state, VRC.CH_ACTIVE);
        assertEq(
            custody.lastAckedAssignment(),
            keccak256(abi.encode(VRNativeCustody.ASSIGNMENT_DOMAIN, second))
        );
    }

    /// @dev The vector shared with bft-core (its xrepo/fixtures.json): the certified result of the first election of a
    /// deployment and of the first repair that the registry carries out itself, exactly as qualityOutput returns them.
    /// The election contract counts its results from 1, the registry its own from 0, and the root must read both.
    /// Compared on every run; regenerate with VR_WRITE_FIXTURES=true.
    function test_firstRegistryRepairVector() public {
        _bondAndDelegate(0, 1_000 * UCT);
        bytes32 old = custody.lastAckedAssignment();
        bytes32 election = _electFromStake();
        bytes memory first = _certifiedResult(election, 1, 1);
        _ackNext(election);
        pushRecord(RecordKind.Closure, closureData(old, lastH, "previous"));
        _vrApplyAll();

        _queueBoundary(VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE)));
        vm.etch(ADAPTER, hex"60006000fd");
        _vrElect(ORIGIN);
        assertEq(vr.health(), VRC.FAULTED);
        _advance(200, 400);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        bytes32 repair = vr.openOutput();
        assertTrue(vr.output(repair).native);
        assertEq(vr.output(repair).attempt, 0);

        string memory json = string.concat(
            '{"format":"unicity.vr.first-registry-repair/v1","election":"',
            vm.toString(first),
            '","repair":"',
            vm.toString(_certifiedResult(repair, 2, 0)),
            '"}\n'
        );
        string memory path =
            string.concat(vm.projectRoot(), "/test/vr/fixtures/first-registry-repair.json");
        if (vm.envOr("VR_WRITE_FIXTURES", false)) vm.writeFile(path, json);
        assertEq(
            vm.readFile(path),
            json,
            "first-registry-repair.json is stale; regenerate with VR_WRITE_FIXTURES=true"
        );
    }

    function _certifiedResult(bytes32 rid, uint8 authority, uint64 attempt)
        private
        view
        returns (bytes memory)
    {
        (bool exists, QualityResult memory r) = IQuality(VR_ADDR).qualityOutput(rid);
        assertTrue(exists);
        assertEq(r.authority, authority);
        assertEq(r.attempt, attempt);
        return abi.encode(r);
    }

    /// @dev The deployed custody under the native repair's worst: the full 16-member committee, the pending queue full (32
    /// changes: four ForceRemove candidates through all 16 trials of the search, and others of which the output binds 16), and a continuity budget none of them passes (the generation's budget narrowed to maxM 1 and distance
    /// 1/100 once the committee is full), so the native output publishes all 16 seats: StakeCustody reserves 16 lots and VR captures
    /// 16 standing offers and writes the roster, every account cold. The step's NATIVE_VR_GAS covers VR's own work around the
    /// custody's call.
    function test_realCustodyNativeFullSearchSixteenSeats() public {
        _fillIndex();
        bytes32 incumbent = custody.lastAckedAssignment();
        uint64[] memory ids = new uint64[](VRC.MAX_PENDING_CHANGES);
        uint256 k;
        for (uint256 i; i < 4; ++i) {
            ids[k++] = _queueOnly(VRC.K_FORCE_REMOVE, abi.encode(gid(4 * i)));
        }
        ids[k++] =
            _queueOnly(VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE)));
        ids[k++] = _queueOnly(VRC.K_COMMITTEE_LIMITS, abi.encode(uint32(4), uint32(16), uint32(16)));
        uint64 e = vr.config().knownRootEpoch;
        for (uint256 i; i < 6; ++i) {
            ids[k++] = _queueOnly(
                VRC.K_SCHEDULE_ACTIVATION,
                abi.encode(
                    keccak256(abi.encode("unicity.rule/native", i)),
                    keccak256("rel"),
                    e + 3,
                    uint64(ucTime + 7 days),
                    "gas"
                )
            );
        }
        for (uint256 i; i < 18; ++i) {
            ids[k++] = _queueOnly(
                VRC.K_UPDATE_PARTITION,
                abi.encode(
                    uint32(7 + i),
                    abi.encodePacked(uint8(0x80), uint8(i)),
                    keccak256(abi.encode(i)),
                    new bytes(32)
                )
            );
        }
        for (uint64 early = 400; early > 200; early -= 100) {
            ids[k++] = _queueOnly(
                VRC.K_SET_PARAMETERS,
                abi.encode(uint32(1), uint64(800), early, uint64(10_000), uint64(18_000))
            );
        }
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        // Only one SetParameters can be Scheduled, so the last stays Queued.
        for (uint256 i; i + 1 < k; ++i) {
            vr.execute(ids[i]);
        }
        assertEq(vr.pendingChanges().length, VRC.MAX_PENDING_CHANGES, "the pending queue is full");
        _narrowContinuity(1, 1, 100);
        vm.etch(ADAPTER, hex"60006000fd");
        _vrElect(ORIGIN);
        assertEq(vr.health(), VRC.FAULTED);
        _advance(200, 400);
        _coolAll();
        vm.cool(standingFacet);
        uint256 g0 = gasleft();
        uint8 outcome = _vrElect(ORIGIN);
        uint256 used = g0 - gasleft();
        assertEq(outcome, VRC.ELECT_RESERVED);
        bytes32 result = _checkNativeReservation(incumbent, 16);
        assertEq(
            vr.output(result).changes.length,
            16,
            "the fee and limits changes, six activations, eight partition updates; no ForceRemove"
        );
        console2.log(
            "elect, custody repair path, full queue, 16 seats after 16 trials, cold:", used
        );
    }

    /// @dev Narrows the generation's continuity budget (V+24: maxM, distNum, distDen, then maxGas) in storage.
    function _narrowContinuity(uint64 maxM, uint64 num, uint64 den) private {
        bytes32 slot = bytes32(uint256(VRC.NAMESPACE) + 24);
        uint256 w = uint256(vm.load(VR_ADDR, slot));
        w = ((w >> 192) << 192) | (uint256(den) << 128) | (uint256(num) << 64) | uint256(maxM);
        vm.store(VR_ADDR, slot, bytes32(w));
    }

    function _dumpNativeHook(string memory stage) private {
        string memory dir = vm.envOr("VR_NATIVE_HOOK_STATE", string(""));
        if (bytes(dir).length == 0) return;
        vm.dumpState(string.concat(dir, "/", stage, ".json"));
        vm.writeJson(vm.toString(block.chainid), string.concat(dir, "/chain-id.json"));
    }

    function _applyHookPrefix() private {
        uint64 n = roots.recordCount() - vr.recordCursor();
        if (n > 16) n = 16;
        if (n != 0) _vrApply(uint32(n));
    }

    function _queueOnly(uint8 kind, bytes memory payload) private returns (uint64 change) {
        vm.prank(MULTISIG);
        change = vr.queue(kind, payload);
    }

    function _queueBoundary(uint8 kind, bytes memory payload) private returns (uint64 change) {
        vm.prank(MULTISIG);
        change = vr.queue(kind, payload);
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(change);
    }

    function _checkNativeReservation(bytes32 incumbent, uint256 count)
        private
        view
        returns (bytes32 result)
    {
        result = vr.openOutput();
        OutputView memory out = vr.output(result);
        assertTrue(out.native);
        assertEq(out.state, VRC.OUT_PUBLISHED);
        assertEq(out.members.length, count);
        bytes32 assignment = keccak256(abi.encode(VRNativeCustody.ASSIGNMENT_DOMAIN, result));
        bytes32 commitment = VRNativeCustody.commitment(
            result, assignment, incumbent, VRCodec.membersDigest(out.members)
        );
        assertEq(vm.load(address(custody), VRNativeCustody.slot(result)), commitment);
    }

    function _checkResolved(bytes32 result) private view {
        assertEq(vr.output(result).state, VRC.OUT_ACKNOWLEDGED);
        assertEq(vr.recordCursor(), roots.recordCount());
        assertEq(custody.recordCursor(), roots.recordCount());
    }

    function _bondAndDelegate(uint256 i, uint256 amount) private {
        uint256 ownerKey = 0x8000 + i;
        uint256 evmKey = 0x8200 + i;
        (uint64 id, Registration memory r) = _allocateAndOffer(ownerKey, 0x8100 + i, evmKey);
        address owner = vm.addr(ownerKey);
        vm.prank(owner);
        custody.registerStanding(id, r.rootKey, owner);
        bondFor(id, amount);
        DelegationRequest memory request;
        request.id = id;
        request.generation = 1;
        request.binding = Delegation(
            keccak256(bytes(r.rootNodeID)),
            r.rootKey,
            keccak256(bytes(r.evmNodeID)),
            r.evmKey,
            r.payee
        );
        request.expiry = type(uint64).max;
        bytes32 message = election.delegationDigest(request);
        election.admitDelegation(request, sign(ownerKey, message), sign(evmKey, message));
    }
}
