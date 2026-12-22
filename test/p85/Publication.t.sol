// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import {ReservationFlow} from "./ReservationFixture.sol";

import {P85Flow} from "./P85Flow.sol";
import {ElectionPolicy, ElectionStorage} from "../../src/p85/ElectionPolicy.sol";
import {UncheckedPolicy} from "./UncheckedPolicy.sol";
import {
    ElectionParams,
    Limits,
    Policy,
    RecordKind,
    SessionClosedData,
    ReserveInput,
    Delegation
} from "../../src/p85/P85Types.sol";

/// @notice PR3 slice 4: possession proofs, publication and the mandatory K commitment of a reserved result.
contract PublicationTest is ReservationFlow {
    address internal constant SYS = address(0xff00000000000000000000000000000000000001);
    bytes32 internal constant ORIGIN = keccak256("origin/1");
    bytes32 internal resultID;

    function _electionParams() internal pure override returns (ElectionParams memory) {
        return ElectionParams({
            nMin: 2,
            nTarget: 10,
            nMax: 16,
            maxM: 4,
            distNum: 1,
            distDen: 4,
            cadenceRounds: 100_000,
            cadenceSeconds: 604_800
        });
    }

    function setUp() public override {
        super.setUp();
        clock(100_000, 604_800);
        vm.prank(SYS);
        _reserveFixture(ORIGIN);
        resultID = election.openResult();
    }

    function _evm(uint256 i) internal returns (bytes memory) {
        return compressed(evmPk(i));
    }

    function _pop(uint256 i) internal returns (ElectionStorage.PoPInput memory) {
        bytes memory key = _evm(i);
        bytes32 d = election.popDigest(resultID, gid(i), keccak256(key));
        return ElectionStorage.PoPInput(gid(i), key, sign(evmPk(i), d));
    }

    function _all() internal returns (ElectionStorage.PoPInput[] memory pops) {
        pops = new ElectionStorage.PoPInput[](N_GENESIS);
        for (uint256 i; i < N_GENESIS; ++i) {
            pops[i] = _pop(i);
        }
    }

    function _publish() internal {
        election.submitAssignmentPoPs(resultID, _all());
        election.finalizeCandidate(resultID);
    }

    // --- K -------------------------------------------------------------------------------------

    function test_theRecoveryAuthorizationIsWrittenWithTheReservation() public view {
        ElectionStorage.RecoveryAuthorization memory a = election.recoveryAuthorization(resultID);
        Asg memory inc = asg(GENESIS_ASSIGNMENT);
        assertEq(a.resultID, resultID);
        assertEq(a.incumbent, GENESIS_ASSIGNMENT);
        assertEq(a.incumbentExposureDigest, inc.exposureDigest);
        assertEq(a.incumbentKeyDigest, inc.keyDigest);
        assertEq(a.snapshotDigest, election.result(resultID).snapshotDigest);
        assertEq(a.policyDigest, keccak256(abi.encode(custody.policyTerms(GENESIS_ASSIGNMENT))));
        assertTrue(a.contractsDigest != bytes32(0) && a.kCommit != bytes32(0));
        assertEq(
            a.kCommit,
            keccak256(
                abi.encode(
                    keccak256("unicity.p85.recovery-authorization"),
                    NETWORK,
                    block.chainid,
                    resultID,
                    a.snapshotDigest,
                    a.incumbent,
                    a.incumbentExposureDigest,
                    a.incumbentKeyDigest,
                    a.policyDigest,
                    a.contractsDigest
                )
            )
        );
        assertFalse(election.publication(resultID).published);
    }

    function test_theContractsDigestNamesTheDeployment() public view {
        bytes32 want = keccak256(
            abi.encode(
                keccak256("unicity.p85.contracts"),
                block.chainid,
                address(custody),
                address(custody).codehash,
                address(election),
                address(election).codehash,
                address(evidence),
                address(evidence).codehash,
                address(election.selection()),
                address(election.selection()).codehash,
                address(election.policySource()),
                address(election.policySource()).codehash,
                address(roots)
            )
        );
        assertEq(election.recoveryAuthorization(resultID).contractsDigest, want);
    }

    // --- possession proofs -----------------------------------------------------------------

    function test_aValidProofIsStoredOnceAndRepeatsAreNoOps() public {
        ElectionStorage.PoPInput[] memory one = new ElectionStorage.PoPInput[](1);
        one[0] = _pop(0);
        vm.expectEmit(true, true, false, true, address(election));
        emit ElectionStorage.PoPAccepted(resultID, gid(0), keccak256(one[0].signature));
        election.submitAssignmentPoPs(resultID, one);
        assertEq(election.popHash(resultID, gid(0)), keccak256(one[0].signature));
        assertEq(election.publication(resultID).popCount, 1);
        election.submitAssignmentPoPs(resultID, one); // exact repeat
        assertEq(election.publication(resultID).popCount, 1);
    }

    function test_aSecondValidProofForAStoredSlotIsRefused() public {
        ElectionStorage.PoPInput[] memory one = new ElectionStorage.PoPInput[](1);
        one[0] = _pop(0);
        election.submitAssignmentPoPs(resultID, one);
        // the same key signs the same digest again with another nonce: a distinct, valid, low-s signature
        bytes32 d = election.popDigest(resultID, gid(0), keccak256(one[0].evmKey));
        (uint8 v, bytes32 r, bytes32 s) = vm.signWithNonceUnsafe(evmPk(0), d, 12345);
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        if (uint256(s) > n / 2) {
            s = bytes32(n - uint256(s));
            v = v == 27 ? 28 : 27;
        }
        one[0].signature = abi.encodePacked(r, s, v);
        assertTrue(keccak256(one[0].signature) != election.popHash(resultID, gid(0)));
        vm.expectRevert(abi.encodeWithSelector(ElectionStorage.PoPConflict.selector, gid(0)));
        election.submitAssignmentPoPs(resultID, one);
        assertEq(election.publication(resultID).popCount, 1);
    }

    function test_aSignatureOverAnotherContextIsRefused() public {
        // the delegation digest of the same member, signed by the same key, is not a possession proof
        ElectionStorage.PoPInput[] memory one = new ElectionStorage.PoPInput[](1);
        one[0] = _pop(0);
        one[0].signature = sign(evmPk(0), keccak256("unicity.p85.admitDelegation"));
        vm.expectRevert(abi.encodeWithSelector(ElectionStorage.BadPossession.selector, gid(0)));
        election.submitAssignmentPoPs(resultID, one);
    }

    function test_aSignatureByAnotherKeyIsRefused() public {
        ElectionStorage.PoPInput[] memory one = new ElectionStorage.PoPInput[](1);
        one[0] = _pop(0);
        one[0].signature =
            sign(evmPk(1), election.popDigest(resultID, gid(0), keccak256(one[0].evmKey)));
        vm.expectRevert(abi.encodeWithSelector(ElectionStorage.BadPossession.selector, gid(0)));
        election.submitAssignmentPoPs(resultID, one);
    }

    function test_theKeyMustBeTheMembersFrozenEvmKey() public {
        ElectionStorage.PoPInput[] memory one = new ElectionStorage.PoPInput[](1);
        bytes memory other = compressed(evmPk(1));
        one[0] = ElectionStorage.PoPInput(
            gid(0), other, sign(evmPk(1), election.popDigest(resultID, gid(0), keccak256(other)))
        );
        vm.expectRevert(abi.encodeWithSelector(ElectionStorage.WrongEvmKey.selector, gid(0)));
        election.submitAssignmentPoPs(resultID, one);
    }

    function test_onlyFrozenMembersCanBeProved() public {
        ElectionStorage.PoPInput[] memory one = new ElectionStorage.PoPInput[](1);
        one[0] = _pop(0);
        one[0].id = 99;
        vm.expectRevert(abi.encodeWithSelector(ElectionStorage.NotMember.selector, uint64(99)));
        election.submitAssignmentPoPs(resultID, one);
    }

    function test_batchesAreBounded() public {
        ElectionStorage.PoPInput[] memory none = new ElectionStorage.PoPInput[](0);
        vm.expectRevert(ElectionStorage.BatchSize.selector);
        election.submitAssignmentPoPs(resultID, none);
        ElectionStorage.PoPInput[] memory many = new ElectionStorage.PoPInput[](33);
        vm.expectRevert(ElectionStorage.BatchSize.selector);
        election.submitAssignmentPoPs(resultID, many);
    }

    function test_aProofForAnUnknownResultIsRefused() public {
        ElectionStorage.PoPInput[] memory pops = _all();
        vm.expectRevert(ElectionStorage.NotReserved.selector);
        election.submitAssignmentPoPs(keccak256("nope"), pops);
    }

    // --- publication ------------------------------------------------------------------------

    function test_publicationNeedsEveryProof() public {
        ElectionStorage.PoPInput[] memory some = new ElectionStorage.PoPInput[](N_GENESIS - 1);
        for (uint256 i; i < some.length; ++i) {
            some[i] = _pop(i);
        }
        election.submitAssignmentPoPs(resultID, some);
        vm.expectRevert(ElectionStorage.MissingProofs.selector);
        election.finalizeCandidate(resultID);
    }

    function test_finalizeWritesTheFixedProofSlots() public {
        election.submitAssignmentPoPs(resultID, _all());
        vm.expectEmit(true, false, false, false, address(election));
        emit ElectionStorage.CandidatePublished(resultID, bytes32(0));
        election.finalizeCandidate(resultID);
        ElectionStorage.Publication memory p = election.publication(resultID);
        assertTrue(p.published);
        assertEq(p.popCount, N_GENESIS);
        ElectionStorage.Result memory r = election.result(resultID);
        Asg memory a = asg(r.assignmentID);
        bytes32 fold = keccak256("unicity.p85.pop-set");
        for (uint256 i; i < N_GENESIS; ++i) {
            fold = keccak256(abi.encode(fold, gid(i), election.popHash(resultID, gid(i))));
        }
        assertEq(p.popSetDigest, fold);
        // the frozen delegation records (node ids, keys, payee) are committed: folded from the election's own delegation views
        bytes32 bindings = keccak256("unicity.p85.frozen-bindings");
        for (uint256 i; i < N_GENESIS; ++i) {
            (Delegation memory d, bytes32 bh,) = election.delegation(gid(i), 1);
            assertEq(
                bh,
                keccak256(
                    abi.encode(
                        keccak256("unicity.p85.delegation-binding"),
                        gid(i),
                        uint64(1),
                        d.rootNodeID,
                        keccak256(d.rootKey),
                        d.evmNodeID,
                        keccak256(d.evmKey),
                        d.operatorPayee
                    )
                ),
                "a binding hash is recomputable from the record's fields"
            );
            bindings = keccak256(abi.encode(bindings, gid(i), bh));
        }
        assertEq(
            p.primaryHash,
            keccak256(
                abi.encode(
                    keccak256("unicity.p85.primary-commitment"),
                    NETWORK,
                    block.chainid,
                    address(custody),
                    address(election),
                    resultID,
                    r.assignmentID,
                    r.predecessor,
                    r.attempt,
                    r.snapshotDigest,
                    a.exposureDigest,
                    a.keyDigest,
                    fold,
                    bindings
                )
            )
        );
        assertEq(p.assignmentID, r.assignmentID);
        assertEq(p.snapshotDigest, r.snapshotDigest);
    }

    function test_publishedResultsAcceptNothingMore() public {
        _publish();
        vm.expectRevert(ElectionStorage.AlreadyPublished.selector);
        election.finalizeCandidate(resultID);
        ElectionStorage.PoPInput[] memory pops = _all();
        vm.expectRevert(ElectionStorage.AlreadyPublished.selector);
        election.submitAssignmentPoPs(resultID, pops);
    }

    function test_aMemberWhoRetiredAfterTheSnapshotBlocksPublication() public {
        election.submitAssignmentPoPs(resultID, _all());
        requestRetirement(2);
        vm.expectRevert(abi.encodeWithSelector(ElectionStorage.NotCovered.selector, gid(2)));
        election.finalizeCandidate(resultID);
        assertFalse(election.publication(resultID).published);
    }

    function test_aMemberWhoLostCoverageBlocksPublication() public {
        election.submitAssignmentPoPs(resultID, _all());
        // a penalty reduces the lot below weight * bondUnit: simulate by lowering remaining principal directly
        uint256 lot = lotOf(gid(1));
        bytes32 slot1 = bytes32(uint256(keccak256(abi.encode(lot, uint256(27)))) + 1); // lots mapping word 1: remaining | penalized
        bytes32 word = vm.load(address(custody), slot1);
        // remaining is the low 128 bits
        vm.store(
            address(custody),
            slot1,
            bytes32((uint256(word) >> 128 << 128) | (uint256(word) & type(uint128).max) - 1)
        );
        vm.expectRevert(abi.encodeWithSelector(ElectionStorage.NotCovered.selector, gid(1)));
        election.finalizeCandidate(resultID);
    }

    // custody storage slots (forge inspect StakeCustody storageLayout; the same constants bft-core's evmstate layout uses)
    uint256 internal constant CUSTODY_POSITIONS = 22;
    uint256 internal constant CUSTODY_LOTS = 27;
    uint256 internal constant CUSTODY_SESSIONS = 35;
    uint256 internal constant CUSTODY_ASSIGNMENTS = 32;

    function test_anExcludedMemberBlocksPublication() public {
        election.submitAssignmentPoPs(resultID, _all());
        vm.mockCall(
            address(evidence), abi.encodeWithSignature("excluded(uint64)", gid(1)), abi.encode(true)
        );
        vm.expectRevert(abi.encodeWithSelector(ElectionStorage.NotCovered.selector, gid(1)));
        election.finalizeCandidate(resultID);
    }

    function test_aReleasedLotInAnExposureBlocksPublication() public {
        election.submitAssignmentPoPs(resultID, _all());
        // only the category changes (word 2 of the lot, low byte: 4 = released); the remaining principal still covers the weight
        bytes32 slot = bytes32(uint256(keccak256(abi.encode(lotOf(gid(3)), CUSTODY_LOTS))) + 2);
        bytes32 word = vm.load(address(custody), slot);
        vm.store(address(custody), slot, bytes32((uint256(word) >> 8 << 8) | 4));
        vm.expectRevert(abi.encodeWithSelector(ElectionStorage.NotCovered.selector, gid(3)));
        election.finalizeCandidate(resultID);
    }

    function test_aGenerationChangeAfterTheSnapshotBlocksPublication() public {
        election.submitAssignmentPoPs(resultID, _all());
        // the member's open generation moves on (word 4 of the position, low 8 bytes)
        bytes32 slot = bytes32(uint256(keccak256(abi.encode(gid(0), CUSTODY_POSITIONS))) + 4);
        vm.store(address(custody), slot, bytes32(uint256(vm.load(address(custody), slot)) + 1));
        vm.expectRevert(abi.encodeWithSelector(ElectionStorage.NotCovered.selector, gid(0)));
        election.finalizeCandidate(resultID);
    }

    /// @dev Custody and the election move together (`resultResolved` closes the election's result in the same transaction that closes the
    /// session), so a closed session under a still-reserved result cannot arise from records; the guard is forced here with custody's
    /// session state written directly.
    function test_aSessionClosedUnderAReservedResultCannotBePublished() public {
        election.submitAssignmentPoPs(resultID, _all());
        bytes32 slot = keccak256(abi.encode(resultID, CUSTODY_SESSIONS)); // sessions[resultID].state
        vm.store(address(custody), slot, bytes32(uint256(3)));
        vm.expectRevert(ElectionStorage.SessionNotOpen.selector);
        election.finalizeCandidate(resultID);
    }

    function test_anAssignmentNoLongerReservedUnderAnOpenSessionCannotBePublished() public {
        election.submitAssignmentPoPs(resultID, _all());
        bytes32 slot =
            keccak256(abi.encode(election.result(resultID).assignmentID, CUSTODY_ASSIGNMENTS));
        vm.store(address(custody), slot, bytes32(uint256(2))); // assignments[id].state = Active
        vm.expectRevert(ElectionStorage.SessionNotOpen.selector);
        election.finalizeCandidate(resultID);
    }

    function test_aClosedSessionCannotBePublished() public {
        election.submitAssignmentPoPs(resultID, _all());
        clock(100_010, 604_810);
        pushRecord(RecordKind.SessionClosed, abi.encode(SessionClosedData(resultID)));
        applyAll();
        vm.expectRevert(ElectionStorage.NotReserved.selector);
        election.finalizeCandidate(resultID);
    }
}

/// @notice K carries the policy terms captured by the incumbent assignment, not the snapshot in force when the result is reserved.
contract PublicationPolicyTest is ReservationFlow {
    address internal constant SYS = address(0xff00000000000000000000000000000000000001);

    function _electionParams() internal pure override returns (ElectionParams memory) {
        return ElectionParams({
            nMin: 2,
            nTarget: 10,
            nMax: 16,
            maxM: 4,
            distNum: 1,
            distDen: 4,
            cadenceRounds: 100_000,
            cadenceSeconds: 604_800
        });
    }

    function test_kCapturesTheIncumbentsPolicyNotTheCurrentOne() public {
        UncheckedPolicy source = new UncheckedPolicy(_defaultPolicy());
        _deployManual(address(source), Limits({vMax: 128, lMax: 8, rMax: 4, maxBatch: 32}));
        Policy memory later = _defaultPolicy();
        later.penaltyBps = 150;
        source.addSnapshot(later);
        clock(100_000, 604_800);
        vm.prank(SYS);
        _reserveFixture(keccak256("origin"));
        ElectionStorage.RecoveryAuthorization memory a =
            election.recoveryAuthorization(election.openResult());
        assertEq(a.policyDigest, keccak256(abi.encode(_defaultPolicy())), "the genesis terms");
        assertTrue(a.policyDigest != keccak256(abi.encode(later)));
    }
}
