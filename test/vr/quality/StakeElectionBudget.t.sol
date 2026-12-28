// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {StakeValuesBase} from "./StakeValues.t.sol";
import {VRGovernanceFacetPos} from "../../../src/vr/pos/build/VRGovernanceFacetPos.sol";
import {ValidatorRegistry} from "../../../src/vr/ValidatorRegistry.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {Service} from "../../../src/p85/quality/Service.sol";
import {ElectionParams} from "../../../src/p85/P85Types.sol";
import {QualityEvidence} from "../../../src/p85/quality/QualityTypes.sol";

/// Elections of sixteen members with the highest permitted voting limit, after it was lowered. The rule on groups costs the most there.
abstract contract StakeElectionBudget is StakeValuesBase {
    // Two thirds of the production allowance of 16 million.
    uint64 private constant TEST_CAP = 10_666_666;

    constructor() {
        genesisSize = 16;
    }

    function _electionParams() internal pure override returns (ElectionParams memory p) {
        p = super._electionParams();
        p.nMin = 4;
    }

    function _maxVotingStake() internal pure override returns (uint128) {
        return uint128(Service.MAX_SEAT_VOTES) * _bondUnit();
    }

    function _vrGenesis() internal override returns (ValidatorRegistry.Genesis memory g) {
        g = super._vrGenesis();
        bytes memory query = abi.encodeCall(adapter.gasBounds, ());
        (bool ok, bytes memory raw) = ADAPTER.staticcall(query);
        assertTrue(ok);
        uint64[8] memory bounds = abi.decode(raw, (uint64[8]));
        assertEq(bounds[0], 16_000_000);
        bounds[0] = TEST_CAP;
        vm.mockCall(ADAPTER, query, abi.encode(bounds));
    }

    function _cold(QualityEvidence memory e) internal returns (uint8 outcome) {
        vm.clearMockedCalls();
        assertEq(vr.activeModule().meta.gasBounds[0], TEST_CAP);
        vm.cool(VRGovernanceFacetPos(facets[0]).VIEWS());
        vm.cool(address(election.selection().CORE()));
        _coolAll();
        for (uint256 i; i < 4; ++i) {
            vm.cool(qualityFacets[i]);
        }
        uint256 gas = gasleft();
        outcome = consume(e);
        gas -= gasleft();
        emit log_named_uint("gas of the election entry", gas);
        assertLt(gas, 40_000_000);
        assertEq(vr.health(), VRC.HEALTHY);
    }
}

contract StakeElectionLoweringTest is StakeElectionBudget {
    function _initialBond(uint256) internal pure override returns (uint256) {
        return 200 * UCT;
    }

    /// The change limits permit a cut of all by any factor, so one result lowers them to half.
    function test_allLoweredFromTheHighestLimit() public {
        _values(100, 100);
        _bids(4, 200 * UCT);
        _advance(600, 1200);
        assertEq(_cold(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        _ackR2(rid);
        for (uint64 id = 1; id <= 16; ++id) {
            if (_seated(id)) assertEq(_raw(id), 10);
        }
    }
}

/// The most expensive page of trials found by a search over about 42,000 committees, with exits and poor service: nine members want
/// to leave, two are silent, and four bids wait. Every trial applies the rule on groups to almost all of them.
contract StakeElectionWorstPageTest is StakeElectionBudget {
    uint8[16] private weights = [17, 18, 18, 17, 18, 18, 19, 18, 18, 18, 18, 18, 18, 20, 20, 20];
    uint8[16] private stakes = [25, 25, 25, 25, 25, 23, 25, 25, 23, 25, 18, 25, 24, 21, 25, 25];
    uint256 private constant EXITS =
        1 << 1 | 1 << 2 | 1 << 4 | 1 << 6 | 1 << 7 | 1 << 8 | 1 << 9 | 1 << 12 | 1 << 15;

    function _initialBond(uint256 i) internal view override returns (uint256) {
        return uint256(weights[i]) * _bondUnit();
    }

    function test_worstPage() public {
        for (uint64 i; i < 16; ++i) {
            if (stakes[i] > weights[i]) {
                _topTo(i + 1, 10 * uint256(weights[i]), 10 * uint256(stakes[i]));
            }
            if (EXITS >> i & 1 == 0) continue;
            vm.prank(vm.addr(ownerPk(i)));
            custody.requestRetirement(i + 1);
        }
        _bids(1, 140 * UCT);
        _bids(1, 170 * UCT);
        _bids(1, 250 * UCT);
        _bids(1, 130 * UCT);
        _values(110, 140);
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        e.rows[8].evmTurns = e.rows[8].evmSuccesses = 0;
        e.rows[10].evmSuccesses = 0;
        assertEq(_cold(e), VRC.ELECT_RESERVED);
    }
}
