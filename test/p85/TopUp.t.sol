// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {P85Flow} from "./P85Flow.sol";
import {UncheckedPolicy} from "./UncheckedPolicy.sol";
import {CustodyStorage} from "../../src/p85/CustodyStorage.sol";
import {Policy} from "../../src/p85/P85Types.sol";
import {PolicyBounds} from "../../src/p85/PolicyBounds.sol";
import {FixedPolicy} from "../../src/p85/FixedPolicy.sol";

contract TopUpTest is P85Flow {
    function _exactBalance() private view {
        assertEq(
            address(custody).balance,
            custody.totalFree() + custody.totalEncumbered() + custody.totalDraining()
                + custody.totalCredits()
        );
    }

    function test_existingBondOnlyAndSafeRetry() public {
        uint64 id = gid(0);
        address owner = vm.addr(ownerPk(0));
        vm.deal(owner, 10 * UCT);
        vm.deal(address(this), UCT);
        vm.expectRevert(CustodyStorage.NotOwner.selector);
        custody.topUp{value: UCT}(id, 1, GENESIS_BOND);
        vm.startPrank(owner);
        vm.expectRevert(CustodyStorage.UnknownIdentity.selector);
        custody.topUp{value: UCT}(999, 1, 0);
        vm.expectRevert(CustodyStorage.StaleGeneration.selector);
        custody.topUp{value: UCT}(id, 2, GENESIS_BOND);
        vm.expectRevert(CustodyStorage.ZeroValue.selector);
        custody.topUp(id, 1, GENESIS_BOND);
        vm.expectRevert(CustodyStorage.TopUpTooSmall.selector);
        custody.topUp{value: UCT - 1}(id, 1, GENESIS_BOND);
        uint256 encumbered = custody.totalEncumbered();
        vm.expectEmit(true, true, true, true, address(custody));
        emit CustodyStorage.ToppedUp(id, 1, owner, UCT);
        custody.topUp{value: UCT}(id, 1, GENESIS_BOND);
        vm.expectRevert(CustodyStorage.StalePrincipal.selector);
        custody.topUp{value: UCT}(id, 1, GENESIS_BOND);
        assertEq(custody.totalEncumbered(), encumbered + UCT);
        assertEq(custody.assignmentPrincipal(GENESIS_ASSIGNMENT, id), GENESIS_BOND);
        assertEq(lotsOf(id).length, 1);
        assertEq(lotv(lotOf(id)).refCount, 1);
        assertEq(owner.balance, 9 * UCT);
        vm.stopPrank();
        _exactBalance();
    }

    function test_unlistedBondAndOverflow() public {
        uint64 id = register(0x7000, 0x7001, address(0x7002));
        address owner = vm.addr(0x7000);
        vm.deal(owner, uint256(type(uint128).max) + UCT);
        vm.startPrank(owner);
        vm.expectRevert(CustodyStorage.NoOpenLots.selector);
        custody.topUp{value: UCT}(id, 1, 0);
        custody.bond{value: UCT}(id);
        custody.topUp{value: type(uint128).max - UCT}(id, 1, UCT);
        vm.expectRevert(CustodyStorage.AmountTooLarge.selector);
        custody.topUp{value: UCT}(id, 1, type(uint128).max);
        assertEq(custody.totalFree(), type(uint128).max);
        assertEq(lotv(lotOf(id)).initial, type(uint128).max);
        vm.stopPrank();
        _exactBalance();
    }

    function test_zeroMinimumRejected() public {
        Policy memory p = _defaultPolicy();
        p.minTopUp = 0;
        vm.expectRevert(
            abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, bytes32("minTopUp"))
        );
        new FixedPolicy(p, 1_800, 1_800);
    }

    function test_policyMaximaRetirementAndClaim() public {
        Policy memory p = _defaultPolicy();
        UncheckedPolicy source = new UncheckedPolicy(p);
        _deployManual(address(source), _manifestLimits());
        p.minTopUp = uint128(2 * UCT);
        p.lifetimeCapBps = 700;
        p.holdRetirement = 3_000;
        p.timeFloor = 7_200;
        source.addSnapshot(p);
        uint64 id = gid(0);
        uint256 lot = lotOf(id);
        address owner = vm.addr(ownerPk(0));
        vm.deal(owner, 10 * UCT);
        vm.startPrank(owner);
        vm.expectRevert(CustodyStorage.TopUpTooSmall.selector);
        custody.topUp{value: UCT}(id, 1, GENESIS_BOND);
        custody.topUp{value: 2 * UCT}(id, 1, GENESIS_BOND);
        source.addSnapshot(_defaultPolicy());
        custody.topUp{value: UCT}(id, 1, GENESIS_BOND + 2 * UCT);
        vm.stopPrank();
        LotV memory l = lotv(lot);
        assertEq(l.capBps, 700);
        assertEq(l.holdRetirement, 3_000);
        assertEq(l.timeFloor, 7_200);
        _exactBalance();
        reachMaturable(0);
        vm.prank(owner);
        vm.expectRevert(CustodyStorage.GenerationClosing.selector);
        custody.topUp{value: UCT}(id, 1, l.remaining);
        assertEq(custody.totalDraining(), l.remaining);
        clock(3_160, 8_409);
        vm.expectRevert(CustodyStorage.RoundGateNotMet.selector);
        matureOne(lot);
        clock(3_161, 8_409);
        vm.expectRevert(CustodyStorage.TimeGateNotMet.selector);
        matureOne(lot);
        clock(3_161, 8_410);
        matureOne(lot);
        address wd = vm.addr(wdPk(0));
        assertEq(creditOf(wd), GENESIS_BOND + 3 * UCT);
        _exactBalance();
        uint256 before = wd.balance;
        vm.prank(wd);
        custody.claim(l.remaining, wd);
        assertEq(wd.balance - before, l.remaining);
        assertEq(creditOf(wd), 0);
        _exactBalance();
        bondFor(id, GENESIS_BOND);
        vm.prank(owner);
        vm.expectRevert(CustodyStorage.StaleGeneration.selector);
        custody.topUp{value: UCT}(id, 1, GENESIS_BOND);
        _exactBalance();
    }
}
