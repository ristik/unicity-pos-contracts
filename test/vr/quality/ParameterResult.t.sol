// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {R2} from "./Round2.t.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {ChangeView, Member, OutputView} from "../../../src/vr/VRTypes.sol";
import {
    Classes,
    Clock,
    Gate,
    QualityEvidence,
    Seat
} from "../../../src/p85/quality/QualityTypes.sol";
import {
    Assessment,
    IQualityPolicy,
    Quality,
    QualityResult,
    QualityStatus
} from "../../../src/vr/Quality.sol";

/// @notice The registry's own result for a timing record with the governed committee, the custody and the service policy in place.
contract ParameterResultTest is R2 {
    /// @dev Pinned in ureth too (crates/unicity/execution/src/quality/tests/host.rs).
    bytes32 private constant OUTCOMES_SHA256 =
        0x74c83a31c252c7d2c48707380809dc48cb6e262b07899b2798ed951055e1dd41;

    constructor() {
        genesisSize = 7;
    }

    /// @dev Member 3 holds more than its vote needs, so a loss leaves enough.
    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return i == 2 ? 150 * UCT : 100 * UCT;
    }

    function _record(uint64 earlyEnd) private returns (uint64) {
        vm.prank(MULTISIG);
        return vr.queue(
            VRC.K_SET_PARAMETERS,
            abi.encode(uint32(1), uint64(800), earlyEnd, uint64(10_000), uint64(18_000))
        );
    }

    /// @dev Queued early enough, so that a test can schedule it in the block it wants.
    function _ready(uint64 earlyEnd) private returns (uint64 id) {
        id = _record(earlyEnd);
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
    }

    function _assess(bool allPoor) private returns (uint8) {
        QualityEvidence memory e = sample(gate());
        for (uint256 i; allPoor && i < e.n; ++i) {
            e.rows[i].evmTurns = e.rows[i].evmSuccesses = 0;
        }
        return consume(e);
    }

    /// @dev This block's election makes the result for `id`: the sitting committee, no departure and nothing but the record.
    function _own(uint64 id) private returns (bytes32 rid) {
        assertEq(gate().path, 1);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        rid = vr.openOutput();
        OutputView memory o = vr.output(rid);
        assertTrue(o.native);
        assertEq(o.state, VRC.OUT_PUBLISHED);
        assertEq(o.changes.length, 1);
        assertEq(o.changes[0], id);
        Member[] memory sitting = vr.committee();
        assertEq(o.members.length, sitting.length);
        for (uint256 i; i < sitting.length; ++i) {
            assertEq(o.members[i].id, sitting[i].id);
            assertEq(o.members[i].generation, sitting[i].generation);
            assertEq(o.members[i].weight, sitting[i].weight);
            assertEq(o.members[i].rawWeight, sitting[i].rawWeight);
            assertEq(o.members[i].rootKeyHash, sitting[i].rootKeyHash);
            assertEq(o.members[i].evmKeyHash, sitting[i].evmKeyHash);
        }
        (bool found, QualityResult memory q) = quality.qualityOutput(rid);
        assertTrue(found);
        assertEq(q.authority, 2);
        assertEq(q.mode, 1);
        Classes memory none;
        assertEq(abi.encode(q.classes), abi.encode(none));
        for (uint256 i; i < q.departures.length; ++i) {
            assertEq(q.departures[i], 0);
        }
    }

    function _inForce(uint64 id) private view {
        (,, uint64 current,) = vr.parameters();
        assertEq(current, id);
    }

    function _marks() private view returns (bytes memory) {
        (uint16 moved, uint16 excluded, uint32 marks) = quality.selectionChanges();
        return abi.encode(moved, excluded, marks);
    }

    /// The committee's service is too poor for any change, so the ordinary election holds. The record still gets its result.
    function test_resultOnHold() public {
        uint64 id = _ready(400);
        vr.execute(id);
        assertEq(_assess(true), VRC.ELECT_NO_CANDIDATE);
        (bool found, Assessment memory a,,,) = quality.lastAssessment();
        assertTrue(found);
        assertEq(a.reason, 1);
        _is(id, VRC.CH_SCHEDULED);
        _advance(1, 1);
        _ackR2(_own(id));
        _inForce(id);
        _advance(600, 1200);
        assertEq(_assess(true), VRC.ELECT_NO_CANDIDATE);
    }

    function test_turnAfterAnAssessmentWithoutAResult() public {
        uint64 id = _ready(400);
        vr.execute(id);
        assertEq(_assess(false), VRC.ELECT_NO_CANDIDATE);
        _advance(1, 1);
        _ackR2(_own(id));
        _inForce(id);
    }

    function test_resultInRepairModeAndAfterAFailedReservation() public {
        uint64 id = _ready(400);
        vr.execute(id);
        QualityEvidence memory e = sample(gate());
        vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
        assertEq(consume(e), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        _advance(1, 1);
        bytes32 rid = _own(id);
        assertEq(vr.health(), VRC.FAULTED);
        vm.clearMockedCalls();
        _ackR2(rid);
        _inForce(id);
        // service goes on by itself
        _advance(600, 1200);
        assertEq(_assess(false), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.HEALTHY);
    }

    function _is(uint64 id, uint8 state) private view {
        assertEq(vr.change(id).state, state);
    }

    function test_neverInAnOrdinaryResult() public {
        uint64 id = _ready(400);
        uint64 fee = _fee();
        vr.execute(id);
        assertEq(_assess(false), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        assertEq(vr.output(rid).changes.length, 1);
        assertEq(vr.output(rid).changes[0], fee);
        _ackR2(rid);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _ackR2(_own(id));
        _inForce(id);
    }

    function test_waitingRemovalSurvivesAndClocksStay() public {
        // the committee takes two applicants first, so there are members with marks of a recent change
        _bids(2, 200 * UCT);
        uint64 id = _ready(400);
        assertEq(_assess(false), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        vm.prank(MULTISIG);
        uint64 removal = vr.queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(2)));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        _ackR2(rid);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        vr.execute(removal);
        vr.execute(id);
        poor[3] = true;

        bytes memory marks = _marks();
        assertTrue(keccak256(marks) != keccak256(new bytes(96)), "no member with a mark");
        QualityStatus memory before = quality.qualityStatus();
        ChangeView memory waiting = vr.change(removal);
        (,,,, Seat[] memory seats) = quality.qualityAssignment();
        rid = _own(id);
        _is(removal, VRC.CH_SCHEDULED);
        _ackR2(rid);
        _inForce(id);
        assertEq(abi.encode(vr.change(removal)), abi.encode(waiting));
        assertEq(_marks(), marks);
        QualityStatus memory later = quality.qualityStatus();
        assertEq(
            abi.encode(later.lastAck, later.lastAttempt),
            abi.encode(before.lastAck, before.lastAttempt)
        );
        (,,,, Seat[] memory carried) = quality.qualityAssignment();
        assertEq(abi.encode(carried), abi.encode(seats));

        // the ordinary election is due when it was before, and performs the removal
        _advance(600 - VRC.MIN_EPOCH_GAP - 10, 1200);
        _one();
        assertFalse(_seated(2));
        _is(removal, VRC.CH_ACTIVE);
    }

    /// Part of a member's stake is gone, another one is excluded and a third wants to leave. The result keeps them all with their
    /// votes; the next service decision treats them as without it.
    function test_lossExclusionAndExitWaitForTheServiceDecision() public {
        uint64 id = _ready(400);
        assertEq(_assess(false), VRC.ELECT_NO_CANDIDATE);
        _bids(2, 100 * UCT);
        bytes32 slot = bytes32(uint256(keccak256(abi.encode(lotOf(3), uint256(27)))) + 1);
        uint256 lot = uint256(vm.load(address(custody), slot));
        uint256 full = custody.assignmentPrincipal(custody.lastAckedAssignment(), 3);
        vm.store(address(custody), slot, bytes32(lot - 25 * UCT));
        _exclude(1);
        vm.prank(vm.addr(ownerPk(1)));
        custody.requestRetirement(2);
        _advance(10, 10);
        vr.execute(id);
        bytes32 rid = _own(id);
        (, QualityResult memory q) = quality.qualityOutput(rid);
        assertEq(q.excluded & 1, 1);
        assertEq(q.primary[2].principal, full - 25 * UCT);
        _ackR2(rid);
        _inForce(id);
        assertTrue(_seated(1) && _seated(2) && _seated(3));
        assertEq(vr.health(), VRC.HEALTHY);

        _one();
        assertFalse(_seated(1), "the exclusion goes first");
        assertTrue(_until(2, 3), "then the exit");
        assertEq(vr.health(), VRC.HEALTHY);
    }

    /// The due time of the service decision keeps the gap after a parameter result, and is otherwise unmoved.
    function test_serviceDecisionKeepsTheGap() public {
        uint64 id = _ready(400);
        assertEq(_assess(false), VRC.ELECT_NO_CANDIDATE);
        uint256 due = quality.qualityStatus().dueProgress;
        _advance(uint64(due - progress) - 1, 1200);
        vr.execute(id);
        bytes32 rid = _own(id);
        uint64 origin = progress + 10;
        _ackR2(rid);
        assertEq(quality.qualityStatus().dueProgress, origin + VRC.MIN_EPOCH_GAP);
        _advance(VRC.MIN_EPOCH_GAP - 1, 1);
        assertEq(gate().path, 1);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_NOT_DUE);
        _advance(1, 1);
        assertEq(gate().path, 2);
    }

    function test_returnedThenCorrected() public {
        uint64 id = _ready(400);
        vr.execute(id);
        assertEq(_assess(false), VRC.ELECT_NO_CANDIDATE);
        _advance(1, 1);
        bytes memory marks = _marks();
        _exactReturn(_own(id));
        _is(id, VRC.CH_SCHEDULED);
        _inForce(0);
        assertEq(_marks(), marks);
        uint64 next = _ready(300);
        vr.execute(next);
        _is(id, VRC.CH_REJECTED);
        assertEq(_assess(false), VRC.ELECT_NO_CANDIDATE);
        _advance(1, 1);
        _ackR2(_own(next));
        _inForce(next);
    }

    /// @dev One block: the gate, then the entry it asks for. The execution client refuses a pair of path and outcome that is not in the
    /// shared table, and with it the block.
    function _admitted(uint8 path) private returns (uint8 outcome) {
        Gate memory g = gate();
        assertEq(g.path, path);
        outcome = g.required ? consume(sample(g)) : _vrElect(ORIGIN);
        string memory file = vm.readFile("test/vr/fixtures/quality-outcomes.json");
        assertEq(sha256(bytes(file)), OUTCOMES_SHA256, "ureth reads another table");
        uint256[] memory row =
            vm.parseJsonUintArray(file, string.concat(".admitted[", vm.toString(path), "]"));
        bool found;
        for (uint256 i; i < row.length; ++i) {
            found = found || row[i] == outcome;
        }
        assertTrue(found, "the client refuses this block");
    }

    /// The outcome is one the execution client admits on every path of the gate, while a record waits for its result.
    function test_outcomeOnEveryPathOfTheGate() public {
        uint64 id = _ready(400);
        vr.execute(id);
        uint256 snap = vm.snapshotState();

        // 2: the service decision without a change, and with one
        assertEq(_admitted(2), VRC.ELECT_NO_CANDIDATE);
        uint256 held = vm.snapshotState();
        require(vm.revertToState(snap));
        _fee();
        assertEq(_admitted(2), VRC.ELECT_RESERVED);
        _is(id, VRC.CH_SCHEDULED);

        // 0: the roots' epoch is not the one of the registry, and a result that is open in the policy only
        require(vm.revertToState(held));
        _advance(1, 1);
        held = vm.snapshotState();
        roots.prepareQuality(ORIGIN, 1, 2);
        assertEq(_admitted(0), VRC.ELECT_DISABLED);
        _is(id, VRC.CH_SCHEDULED);
        require(vm.revertToState(held));
        vm.mockCall(
            address(election), abi.encodeCall(IQualityPolicy.openResult, ()), abi.encode(uint256(1))
        );
        assertEq(_admitted(0), VRC.ELECT_DISABLED);
        _is(id, VRC.CH_SCHEDULED);
        vm.clearMockedCalls();

        // 1: the record's turn, in the very next block
        _advance(1, 1);
        assertEq(_admitted(1), VRC.ELECT_RESERVED);
        _is(id, VRC.CH_BOUND);

        // 3: another change takes the block in repair mode, and the record takes it if that fails
        require(vm.revertToState(held));
        uint64 fee = _fee();
        _advance(vr.activeModule().stallDeadline + 1, 1200);
        held = vm.snapshotState();
        assertEq(_admitted(3), VRC.ELECT_RESERVED);
        _is(fee, VRC.CH_BOUND);
        _is(id, VRC.CH_SCHEDULED);
        require(vm.revertToState(held));
        vm.mockCallRevert(
            address(custody), abi.encodePacked(custody.reserveNative.selector), bytes("fault")
        );
        assertEq(_admitted(3), VRC.ELECT_NO_CANDIDATE);

        // 4: a module without a service policy
        vm.clearMockedCalls();
        require(vm.revertToState(snap));
        vm.store(VR_ADDR, bytes32(uint256(Quality.SLOT) + 8), 0);
        assertEq(_admitted(4), VRC.ELECT_RESERVED);
        _is(id, VRC.CH_BOUND);
    }

    /// Exposures and gas of the call that makes the result, with cold accounts, for the largest committee.
    function test_coldGas() public {
        uint64 id = _ready(400);
        vr.execute(id);
        assertEq(_assess(false), VRC.ELECT_NO_CANDIDATE);
        _advance(1, 1);
        assertEq(gate().path, 1);
        _coolAll();
        for (uint256 i; i < 4; ++i) {
            vm.cool(qualityFacets[i]);
        }
        uint256 before = gasleft();
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        emit log_named_uint("cold parameter election gas", before - gasleft());
        _ackR2(vr.openOutput());
        _inForce(id);
    }
}

contract ParameterResultSixteenTest is ParameterResultTest {
    constructor() {
        genesisSize = 16;
    }
}
