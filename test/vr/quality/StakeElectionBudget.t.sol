// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {StakeValuesBase} from "./StakeValues.t.sol";
import {VRGovernanceFacetPos} from "../../../src/vr/pos/build/VRGovernanceFacetPos.sol";
import {ValidatorRegistry} from "../../../src/vr/ValidatorRegistry.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {Service} from "../../../src/p85/quality/Service.sol";
import {ElectionParams} from "../../../src/p85/P85Types.sol";
import {QualityEvidence} from "../../../src/p85/quality/QualityTypes.sol";

/// The gas of elections of sixteen members after the voting limit was lowered, when every trial has to apply the rule on groups.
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
        return 40_960 * UCT;
    }

    /// The change limits permit a cut of all by any factor, so one result lowers them to half.
    function test_allLoweredFromTheHighestLimit() public {
        _values(100, 20_480);
        _bids(4, 40_960 * UCT);
        _advance(600, 1200);
        assertEq(_cold(sample(gate())), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
        _ackR2(rid);
        for (uint64 id = 1; id <= 16; ++id) {
            if (_seated(id)) assertEq(_raw(id), 2048);
        }
    }
}

/// The most expensive pages of trials that a search over about 600,000 committees found for each size of the votes. Most members want
/// to leave, some are silent and four bids wait. A page that finds a committee in its last trial also builds the result.
abstract contract StakeElectionWorstPage is StakeElectionBudget {
    struct Page {
        uint16[16] weights;
        uint16[16] stakes;
        uint256 exits;
        uint256 silent;
        uint256 noSuccess; // turns, but none served
        uint16[4] bids;
        uint256 minimum;
        uint256 limit;
    }

    function _page() internal pure virtual returns (Page memory);

    function _outcome() internal pure virtual returns (uint8) {
        return VRC.ELECT_RESERVED;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return uint256(_page().weights[i]) * _bondUnit();
    }

    function test_worstPage() public {
        Page memory p = _page();
        for (uint64 i; i < 16; ++i) {
            if (p.stakes[i] > p.weights[i]) {
                _topTo(i + 1, 10 * uint256(p.weights[i]), 10 * uint256(p.stakes[i]));
            }
            if (p.exits >> i & 1 == 0) continue;
            vm.prank(vm.addr(ownerPk(i)));
            custody.requestRetirement(i + 1);
        }
        for (uint256 i; i < 4; ++i) {
            _bids(1, uint256(p.bids[i]) * 10 * UCT);
        }
        _values(10 * p.minimum, 10 * p.limit);
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        for (uint256 i; i < 16; ++i) {
            if (p.silent >> i & 1 != 0) e.rows[i].evmTurns = e.rows[i].evmSuccesses = 0;
            if (p.noSuccess >> i & 1 != 0) e.rows[i].evmSuccesses = 0;
        }
        assertEq(_cold(e), _outcome());
    }
}

contract StakeElectionPendingPage4096Test is StakeElectionWorstPage {
    function _page() internal pure override returns (Page memory) {
        return Page(
            [
                uint16(3349),
                2838,
                3936,
                3926,
                121,
                3846,
                3982,
                3938,
                3768,
                3881,
                3913,
                482,
                3944,
                4096,
                3797,
                3925
            ],
            [
                uint16(3813),
                2879,
                4035,
                3934,
                2672,
                4101,
                4101,
                4050,
                3773,
                4101,
                4101,
                497,
                4092,
                4101,
                4101,
                4018
            ],
            0xfee0,
            0x9000,
            0x0020,
            [uint16(201), 1650, 2853, 4101],
            42,
            3664
        );
    }

    /// The search goes on in the next call.
    function _outcome() internal pure override returns (uint8) {
        return VRC.ELECT_NO_CANDIDATE;
    }
}

contract StakeElectionFoundPage4096Test is StakeElectionWorstPage {
    function _page() internal pure override returns (Page memory) {
        return Page(
            [
                uint16(4096),
                4085,
                3717,
                3704,
                3740,
                3700,
                3800,
                3741,
                3631,
                3762,
                3402,
                3914,
                3831,
                4018,
                3842,
                3776
            ],
            [
                uint16(4101),
                4100,
                4082,
                4015,
                3841,
                3982,
                4101,
                3837,
                4092,
                4085,
                4101,
                3914,
                4089,
                4041,
                4092,
                4085
            ],
            0x79f4,
            0x2000,
            0,
            [uint16(3109), 3893, 4101, 2636],
            2402,
            2802
        );
    }
}

contract StakeElectionFoundPage256Test is StakeElectionWorstPage {
    function _page() internal pure override returns (Page memory) {
        return Page(
            [
                uint16(256),
                255,
                242,
                238,
                237,
                240,
                228,
                211,
                222,
                235,
                239,
                246,
                229,
                238,
                247,
                182
            ],
            [
                uint16(261),
                260,
                261,
                261,
                255,
                251,
                253,
                217,
                228,
                260,
                251,
                259,
                258,
                247,
                256,
                193
            ],
            0xee30,
            0x1200,
            0x0,
            [uint16(204), 212, 219, 231],
            188,
            228
        );
    }
}

contract StakeElectionFoundPage20Test is StakeElectionWorstPage {
    function _page() internal pure override returns (Page memory) {
        return Page(
            [uint16(20), 19, 16, 16, 18, 18, 20, 20, 15, 10, 12, 13, 10, 19, 19, 17],
            [uint16(25), 19, 18, 17, 19, 19, 25, 20, 19, 15, 18, 18, 14, 19, 19, 18],
            0xe0b2,
            0x80a0,
            0x0,
            [uint16(20), 11, 25, 10],
            10,
            19
        );
    }
}
