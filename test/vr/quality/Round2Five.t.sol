// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {R2} from "./Round2.t.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";

contract FiveR2 is R2 {
    constructor() {
        genesisSize = 5;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return (i < 3 ? 200 : 100) * UCT;
    }

    function test_s7_noBidOfAnySizeWorks() public {
        for (uint256 i = 1; i <= 12; ++i) {
            _bids(1, i * 50 * UCT + 50 * UCT);
        }
        uint64 id = _fee();
        _exclude(1);
        bool x = _until(1, 10);
        assertTrue(x, "excluded member still seated");
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }

    function test_s7_afterDeadline() public {
        for (uint256 i = 1; i <= 12; ++i) {
            _bids(1, i * 50 * UCT + 50 * UCT);
        }
        uint64 id = _fee();
        _exclude(1);
        _advance(uint64(vr.activeModule().stallDeadline) + 1, 1200);
        bool x = _until(1, 10);
        assertTrue(x, "excluded member still seated");
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }

    function test_s7_controlSmallMember() public {
        _bids(5, 100 * UCT);
        _exclude(5);
        assertTrue(_until(5, 4));
    }

    function test_s7_controlGrowthWithoutExclusion() public {
        _bids(2, 100 * UCT);
        _one();
        emit log_named_uint("seats now", vr.committee().length);
        _exclude(1);
        assertTrue(_until(1, 4));
    }
}

contract NineR2 is R2 {
    constructor() {
        genesisSize = 9;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return (i == 0 ? 200 : 100) * UCT;
    }

    function test_s8_control() public {
        _bids(5, 100 * UCT);
        _exclude(1);
        assertTrue(_until(1, 4));
    }

    function test_s8_heavyExcludedPlusOnePoor() public {
        _bids(5, 100 * UCT);
        uint64 id = _fee();
        _exclude(1);
        poor[2] = true;
        bool x = _until(1, 10);
        assertTrue(x, "excluded member still seated");
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }

    /// an honest member asks to leave; the exclusion that cannot be carried out holds it as well
    function test_s9_exitHeld() public {
        _bids(5, 100 * UCT);
        _exclude(1);
        poor[2] = true;
        vm.prank(vm.addr(ownerPk(4)));
        custody.requestRetirement(5);
        bool x = _until(5, 6);
        assertTrue(x, "voluntary exit held");
    }

    function test_s9_control() public {
        _bids(5, 100 * UCT);
        poor[2] = true;
        vm.prank(vm.addr(ownerPk(4)));
        custody.requestRetirement(5);
        bool x = _until(5, 6);
        assertTrue(x, "voluntary exit held");
    }
}
