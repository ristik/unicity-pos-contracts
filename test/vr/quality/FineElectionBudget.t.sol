// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {R2} from "./Round2.t.sol";
import {VRGovernanceFacetPos} from "../../../src/vr/pos/build/VRGovernanceFacetPos.sol";
import {ValidatorRegistry} from "../../../src/vr/ValidatorRegistry.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {QualityEvidence} from "../../../src/p85/quality/QualityTypes.sol";

abstract contract FineElectionBudget is R2 {
    uint64 private constant TEST_CAP = 10_000_000;

    constructor() {
        genesisSize = 16;
    }

    function _bondUnit() internal pure override returns (uint128) {
        return uint128(10 * UCT);
    }

    // Limit only the gas metadata cached at genesis. The election itself runs
    // the real adapter with less than two thirds of its production allowance.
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

    function _raiseAndBid(uint16[4] memory bids, bool keepTwo) internal {
        vm.clearMockedCalls();
        assertEq(vr.activeModule().meta.gasBounds[0], TEST_CAP);
        for (uint64 i; i < 16; ++i) {
            uint256 have = _initialBond(i);
            assertEq(vr.committee()[i].weight, have / _bondUnit());
            if (have == 200 * UCT || (keepTwo && (i == 7 || i == 14))) continue;
            address owner = vm.addr(ownerPk(i));
            vm.deal(owner, 200 * UCT);
            vm.prank(owner);
            custody.topUp{value: 200 * UCT - have}(i + 1, 1, have);
        }
        for (uint256 i; i < 4; ++i) {
            _bids(1, uint256(bids[i]) * UCT);
        }
    }

    function _fullQueue(uint16 healthy) internal {
        _raiseAndBid([uint16(125), 140, 150, 105], false);
        for (uint64 i = 1; i <= 32; ++i) {
            vm.prank(MULTISIG);
            if (i > 30) {
                vr.queue(
                    VRC.K_SET_PARAMETERS,
                    abi.encode(uint32(1), uint64(800), 460 - 2 * i, uint64(10_000), uint64(18_000))
                );
                continue;
            }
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
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        // Only one SetParameters can be Scheduled, so the last stays Queued.
        for (uint64 i = 1; i <= 31; ++i) {
            vr.execute(i);
        }
        _electCold(true, healthy);
    }

    /// If not all are healthy, the others miss too many root turns. The evidence then counts everybody.
    function _electCold(bool full, uint16 healthy) internal {
        _advance(600, 1200);
        QualityEvidence memory e = sample(gate());
        assertEq(e.rows.length, 16);
        if (full) {
            for (uint256 i; i < 16; ++i) {
                e.rows[i].lowerNum = 89;
                e.rows[i].lowerDen = 101;
                e.rows[i].upperNum = 97;
                e.rows[i].upperDen = 110;
            }
        }
        if (healthy != type(uint16).max) {
            e.counted = type(uint16).max;
            for (uint256 i; i < 16; ++i) {
                if (healthy >> i & 1 != 0) continue;
                e.rows[i].rootSuccesses = e.rows[i].rootTurns - 2;
                e.rows[i].nextCollectorWeight = 1;
            }
        }
        vm.cool(VRGovernanceFacetPos(facets[0]).VIEWS());
        _coolAll();
        for (uint256 i; i < 4; ++i) {
            vm.cool(qualityFacets[i]);
        }
        uint256 before = gasleft();
        uint8 outcome = consume(e);
        uint256 gas = before - gasleft();
        emit log_named_uint("cold quality entry", gas);
        assertLt(gas, 40_000_000);
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(outcome, VRC.ELECT_RESERVED);
        assertEq(election.frozenMembers(vr.openOutput()).length, 16);
    }
}

contract FineElectionRegressionTest is FineElectionBudget {
    function _initialBond(uint256 i) internal pure override returns (uint256) {
        uint8[16] memory weights = [20, 10, 20, 15, 10, 20, 15, 15, 10, 15, 20, 15, 20, 20, 15, 15];
        return uint256(weights[i]) * _bondUnit();
    }

    function test_ordinaryRaisesDoNotFault() public {
        _raiseAndBid([uint16(105), 1000, 105, 105], true);
        _electCold(false, type(uint16).max);
    }
}

contract FineElectionFullQueueTest is FineElectionBudget {
    function _initialBond(uint256 i) internal pure override returns (uint256) {
        uint8[16] memory weights = [14, 18, 18, 14, 18, 15, 18, 16, 18, 18, 14, 17, 18, 15, 17, 10];
        return uint256(weights[i]) * _bondUnit();
    }

    function test_unevenRaisesWithFullQueue() public {
        _fullQueue(type(uint16).max);
    }
}

/// Only the nine healthy members can raise their weight, and they hold exactly half of it.
/// Of about 25,000 committees tried in the engine this one cost the most.
contract FineElectionCountedTest is FineElectionBudget {
    function _initialBond(uint256 i) internal pure override returns (uint256) {
        uint8[16] memory weights = [14, 18, 12, 17, 18, 20, 20, 20, 17, 16, 18, 20, 16, 20, 20, 10];
        return uint256(weights[i]) * _bondUnit();
    }

    function test_nineRaisesWithCountedMembers() public {
        _fullQueue(38671);
    }
}
