// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {R2} from "./Round2.t.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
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
