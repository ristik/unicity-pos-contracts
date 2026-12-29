// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {R2} from "./Round2.t.sol";
import {IStakeCustody} from "../../../src/p85/IP85.sol";
import {Service} from "../../../src/p85/quality/Service.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {VRChanges} from "../../../src/vr/VRChanges.sol";
import {VRShared} from "../../../src/vr/VRShared.sol";
import {QualityResult} from "../../../src/vr/Quality.sol";
import {Departure, Gate, PolicySpec, Seat} from "../../../src/p85/quality/QualityTypes.sol";
import {
    ElectionParams,
    RecordKind,
    RecoveryAckData,
    BoundaryData
} from "../../../src/p85/P85Types.sol";

abstract contract StakeValuesBase is R2 {
    bytes32 internal latest;

    function _bondUnit() internal pure override returns (uint128) {
        return uint128(10 * UCT);
    }

    function _electionParams() internal pure virtual override returns (ElectionParams memory p) {
        p = super._electionParams();
        p.nMin = 6;
    }

    /// Put other values in force, in base units of the policy the registry holds.
    function _values(uint256 minimum, uint256 limit) internal {
        // Quality.State.spec.minBond and maxVotingStake share this slot.
        bytes32 slot = bytes32(uint256(keccak256("unicity.vr.quality.storage.v1")) + 33);
        PolicySpec memory p = quality.qualityPolicy();
        assertEq(uint256(vm.load(VR_ADDR, slot)), uint256(p.maxVotingStake) << 128 | p.minBond);
        vm.store(VR_ADDR, slot, bytes32(limit * UCT << 128 | minimum * UCT));
        assertEq(quality.qualityPolicy().minBond, minimum * UCT);
        assertEq(quality.qualityPolicy().maxVotingStake, limit * UCT);
    }

    function _raw(uint64 id) internal view returns (uint256) {
        for (uint256 i; i < vr.committee().length; ++i) {
            if (vr.committee()[i].id == id) return vr.committee()[i].rawWeight;
        }
        return 0;
    }

    function _elect() internal returns (uint8 r) {
        r = _one();
        assertEq(vr.health(), VRC.HEALTHY);
    }

    function _topTo(uint64 id, uint256 have, uint256 want) internal {
        address owner = vm.addr(ownerPk(id - 1));
        vm.deal(owner, (want - have) * UCT);
        vm.prank(owner);
        custody.topUp{value: (want - have) * UCT}(id, 1, have * UCT);
    }

    function _return(bytes32 first) internal {
        (,,,, Seat[] memory before) = quality.qualityAssignment();
        _advance(10, 10);
        uint64 h = progress + 120;
        pushRecord(RecordKind.Closure, closureData(GENESIS_ASSIGNMENT, h, "genesis"));
        pushRecord(
            RecordKind.Closure, closureData(election.result(first).assignmentID, h, "primary")
        );
        _vrApplyAll();
        pushRecord(
            RecordKind.RecoveryAck,
            abi.encode(
                RecoveryAckData(
                    first,
                    keccak256("exact return"),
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
        (,,,, Seat[] memory carried) = quality.qualityAssignment();
        assertEq(abi.encode(before), abi.encode(carried));
        assertEq(vr.health(), VRC.HEALTHY);
    }
}

/// The two values as a governed change, for eight members with 200 UCT but two.
contract StakeChangeTest is StakeValuesBase {
    constructor() {
        genesisSize = 8;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return (i == 0 ? 110 : i == 1 ? 100 : 200) * UCT;
    }

    function _queue(uint256 minimum, uint256 limit) private returns (uint64) {
        vm.prank(MULTISIG);
        return vr.queue(VRC.K_SET_STAKE_VALUES, abi.encode(minimum * UCT, limit * UCT));
    }

    function _scheduled(uint256 minimum, uint256 limit) private returns (uint64 id) {
        id = _queue(minimum, limit);
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
        assertEq(vr.change(id).state, VRC.CH_SCHEDULED);
    }

    function _inForce(uint256 minimum, uint256 limit) private view {
        assertEq(quality.qualityPolicy().minBond, minimum * UCT);
        assertEq(quality.qualityPolicy().maxVotingStake, limit * UCT);
    }

    /// An election with nothing else to do binds the change and leaves everybody seated.
    function _bound(uint64 id) private returns (bytes32 rid) {
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        assertEq(vr.change(id).boundTo, rid);
        (, QualityResult memory r) = quality.qualityOutput(rid);
        assertEq(r.primary.length, 8);
        assertEq(r.policy.minBond, 100 * UCT);
        assertEq(r.policy.maxVotingStake, 200 * UCT);
    }

    function test_inForceAtTheBoundary() public {
        uint64 id = _scheduled(140, 150);
        _inForce(100, 200);
        _ackR2(_bound(id));
        _inForce(140, 150);
        assertEq(vr.change(id).state, VRC.CH_ACTIVE);
        assertEq(vr.committee().length, 8);
        assertEq(_raw(3), 20);
        // The next election applies them.
        assertEq(_elect(), VRC.ELECT_RESERVED);
        assertFalse(_seated(2));
        assertEq(_raw(3), 15);
        assertEq(_raw(1), 11);
    }

    function test_inForceAlsoAfterAReturn() public {
        uint64 id = _scheduled(140, 150);
        _return(_bound(id));
        _inForce(140, 150);
        assertEq(vr.change(id).state, VRC.CH_ACTIVE);
        assertEq(_raw(2), 10);
    }

    function test_refusedByTheRoots() public {
        uint64 id = _scheduled(140, 150);
        bytes32 rid = _bound(id);
        _advance(10, 10);
        uint64 h = progress + 150;
        pushRecord(RecordKind.Ack, ackData(rid, h, progress + 160, progress + 161));
        pushRecord(RecordKind.Boundary, abi.encode(BoundaryData(rid, 2, 2, 2, 5_000, false, 1)));
        _vrApplyAll();
        assertEq(_state(rid), VRC.OUT_ACKNOWLEDGED);
        assertEq(vr.change(id).state, VRC.CH_REJECTED);
        _inForce(100, 200);
        _queue(140, 150);
    }

    function test_enoughMembersMustHoldTheMinimum() public {
        // Everybody is below it.
        uint64 id = _queue(210, 400);
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vm.expectRevert(VRShared.PreconditionFailed.selector);
        vr.execute(id);
        assertEq(vr.change(id).state, VRC.CH_QUEUED);
        // The exact quarter is allowed. Three of eight are not.
        assertTrue(quality.enoughHold(uint128(140 * UCT)));
        vm.prank(MULTISIG);
        vr.cancel(id);
        _scheduled(140, 400);
    }

    function test_oneChangeAtATime() public {
        uint64 id = _queue(140, 150);
        _refused(150, 150, VRChanges.TOO_MANY_PENDING);
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
        _refused(150, 150, VRChanges.TOO_MANY_PENDING);
        _ackR2(_bound(id));
        _queue(150, 150);
    }

    function _refused(uint256 minimum, uint256 limit, uint8 code) private {
        vm.prank(MULTISIG);
        vm.expectRevert(abi.encodeWithSelector(VRShared.QueueRefused.selector, code));
        vr.queue(VRC.K_SET_STAKE_VALUES, abi.encode(minimum * UCT, limit * UCT));
    }

    function test_refusedValues() public {
        _refused(90, 200, VRChanges.STAKE_VALUES); // nine votes
        _refused(105, 200, VRChanges.STAKE_VALUES);
        _refused(100, 205, VRChanges.STAKE_VALUES);
        _refused(140, 130, VRChanges.STAKE_VALUES);
        _refused(100, 40970, VRChanges.STAKE_VALUES);
        _refused(type(uint128).max / UCT + 1, 200, VRChanges.NARROW);
        _queue(100, 40960);
    }

    function _switchPayload(address holder) private returns (bytes memory) {
        address next = makeAddr("next module");
        vm.etch(next, ADAPTER.code);
        vm.etch(holder, address(custody).code);
        vm.mockCall(
            next, abi.encodeCall(adapter.liabilityHolder, ()), abi.encode(holder, holder.codehash)
        );
        return abi.encode(next, next.codehash, bytes(""));
    }

    function test_refuseAnotherBondUnitAtQueue() public {
        address holder = makeAddr("next custody");
        bytes memory payload = _switchPayload(holder);
        vm.mockCall(holder, abi.encodeCall(IStakeCustody.bondUnit, ()), abi.encode(20 * UCT));
        vm.prank(MULTISIG);
        vm.expectRevert(
            abi.encodeWithSelector(VRShared.QueueRefused.selector, VRChanges.BAD_METADATA)
        );
        vr.queue(VRC.K_SET_MODULE, payload);
    }

    function test_recheckBondUnitAtActivation() public {
        address holder = makeAddr("next custody");
        bytes memory payload = _switchPayload(holder);
        vm.mockCall(holder, abi.encodeCall(IStakeCustody.bondUnit, ()), abi.encode(10 * UCT));
        vm.prank(MULTISIG);
        uint64 id = vr.queue(VRC.K_SET_MODULE, payload);
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
        bytes32 rid = _bound(id);
        vm.mockCall(holder, abi.encodeCall(IStakeCustody.bondUnit, ()), abi.encode(20 * UCT));
        _ackR2(rid);
        assertEq(vr.change(id).state, VRC.CH_REJECTED);
        assertEq(vr.change(id).rejectReason, VRC.R_HOLDER_MISMATCH);
        assertEq(vr.activeModule().module, ADAPTER);
        assertEq(quality.qualityPolicy().bondUnit, 10 * UCT);
        assertEq(vr.health(), VRC.HEALTHY);
    }
}

/// Seven must stay seated. Two of eight are a quarter, but then only six hold the minimum.
contract StakeChangeRangeTest is StakeValuesBase {
    constructor() {
        genesisSize = 8;
    }

    function _electionParams() internal pure override returns (ElectionParams memory p) {
        p = super._electionParams();
        p.nMin = 7;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return (i < 2 ? 100 : i == 2 ? 150 : 200) * UCT;
    }

    function test_theSmallestCommitteeMustHoldTheMinimum() public {
        assertTrue(quality.enoughHold(uint128(100 * UCT)));
        assertFalse(quality.enoughHold(uint128(140 * UCT)));
        vm.prank(MULTISIG);
        uint64 id = vr.queue(VRC.K_SET_STAKE_VALUES, abi.encode(140 * UCT, 200 * UCT));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vm.expectRevert(VRShared.PreconditionFailed.selector);
        vr.execute(id);
        assertEq(vr.change(id).state, VRC.CH_QUEUED);
        vm.prank(MULTISIG);
        vr.cancel(id);
    }
}

/// Six members with 200 UCT, one with 110 and one with 100.
contract StakeMinimumTest is StakeValuesBase {
    constructor() {
        genesisSize = 8;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return (i == 0 ? 110 : i == 1 ? 100 : 200) * UCT;
    }

    function test_continuing_member_below_minimum() public {
        _bids(1, 130 * UCT);
        _values(140, 200);
        // The smallest leaves first. The other cannot leave in the same result, and the
        // applicant below the new minimum is not admitted in its place.
        assertEq(_elect(), VRC.ELECT_RESERVED);
        assertFalse(_seated(2));
        assertEq(_raw(1), 11);
        assertEq(vr.committee().length, 7);
        // It keeps the seat and the weight, and does not stop the elections.
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        assertEq(_raw(1), 11);
        // Below the minimum a larger stake gives no more weight.
        _topTo(1, 110, 130);
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        assertEq(_raw(1), 11);
        // At the minimum it is an ordinary member again.
        _topTo(1, 130, 140);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        assertEq(_raw(1), 14);
    }

    function test_replacedByAnApplicantAtTheMinimum() public {
        _values(140, 200);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        _bids(1, 200 * UCT);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        assertFalse(_seated(1));
        assertEq(vr.committee().length, 7);
    }

    function test_unchanged_result_with_member_below_minimum() public {
        _values(140, 200);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        uint64 change = _fee();
        assertEq(_elect(), VRC.ELECT_RESERVED);
        assertEq(vr.change(change).state, VRC.CH_ACTIVE);
        assertEq(vr.committee().length, 7);
        assertEq(_raw(1), 11);
    }

    function test_nativeResultKeepsMembersBelowMinimum() public {
        _values(140, 200);
        uint64 change = _fee();
        vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
        _one();
        _advance(600, 1200);
        Gate memory g = gate();
        assertEq(g.path, 3);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        assertEq(vr.change(change).state, VRC.CH_BOUND);
        (, QualityResult memory r) = quality.qualityOutput(vr.openOutput());
        assertEq(r.authority, 2);
        assertEq(r.primary.length, 8);
        assertEq(r.primary[0].rawWeight, 11);
        assertEq(r.primary[1].rawWeight, 10);
        // Neither the check nor the root needs the old values, only that nobody gained.
        ++r.primary[1].rawWeight;
        ++r.primary[1].weight;
        r.primary[1].principal = 110 * UCT;
        assertFalse(quality.checkLimits(r));
    }

    function test_exact_return_under_installed_values() public {
        _values(140, 150);
        _bids(1, 200 * UCT);
        _advance(600, 1200);
        assertEq(consume(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        (, QualityResult memory r) = quality.qualityOutput(rid);
        assertEq(r.departures[1], uint8(Departure.BondIneligible));
        // Two members below the minimum and six above the limit return unchanged.
        _return(rid);
        assertEq(_raw(2), 10);
        assertEq(_raw(3), 20);
    }
}

contract StakeLimitTest is StakeValuesBase {
    constructor() {
        genesisSize = 8;
    }

    function _initialBond(uint256) internal pure override returns (uint256) {
        return 200 * UCT;
    }

    function test_lower_limit_on_existing_weight() public {
        _values(100, 150);
        assertEq(_raw(1), 20);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        for (uint64 id = 1; id <= 8; ++id) {
            assertEq(_raw(id), 15);
        }
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        // The way back raises everybody again.
        _values(100, 200);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        assertEq(_raw(8), 20);
    }

    function test_nativeResultKeepsWeightAboveLimit() public {
        _values(100, 150);
        _fee();
        vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
        _one();
        _advance(600, 1200);
        gate();
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        (, QualityResult memory r) = quality.qualityOutput(vr.openOutput());
        assertEq(r.primary[0].rawWeight, 20);
    }
}

/// Two members with 200 UCT and six with 100. With weights of 15 and 10, three small members
/// would weigh 30 of 90, more than a third. Before, they weighed 30 of 100.
contract StakeLimitBlockedTest is StakeValuesBase {
    constructor() {
        genesisSize = 8;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return (i < 2 ? 200 : 100) * UCT;
    }

    function test_unsafeReductionWaitsAndElectionsContinue() public {
        _values(100, 150);
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        assertEq(_raw(1), 20);
        // A replacement still works while both are above the limit.
        poor[5] = true;
        _bids(1, 200 * UCT);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        assertFalse(_seated(5));
        for (uint256 i; i < vr.committee().length; ++i) {
            if (vr.committee()[i].id > 8) assertLe(vr.committee()[i].rawWeight, 15);
        }
    }
}

/// One function for a change, a genesis plan and the policy an election runs with. The vectors are made by the Go function.
contract StakeValuesVectorsTest is Test {
    function test_stakeValuesVectors() public view {
        string memory json =
            vm.readFile(string.concat(vm.projectRoot(), "/test/vr/fixtures/encoding.json"));
        uint256 n;
        for (uint256 i; vm.keyExistsJson(json, _at(i, "")); ++i) {
            string memory op = vm.parseJsonString(json, _at(i, ".op"));
            if (keccak256(bytes(op)) != keccak256("change.stakeValues")) continue;
            bool ok = Service.stakeValues(
                vm.parseJsonUint(json, _at(i, ".input.minimum")),
                vm.parseJsonUint(json, _at(i, ".input.limit")),
                vm.parseJsonUint(json, _at(i, ".input.unit"))
            );
            assertEq(
                ok,
                vm.parseJsonBool(json, _at(i, ".expect.ok")),
                vm.parseJsonString(json, _at(i, ".name"))
            );
            ++n;
        }
        assertEq(n, 17);
    }

    function _at(uint256 i, string memory rel) private pure returns (string memory) {
        return string.concat(".vectors[", vm.toString(i), "]", rel);
    }
}
