// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {P85Flow} from "./P85Flow.sol";
import {Evidence} from "../../src/p85/Evidence.sol";
import {CustodyStorage} from "../../src/p85/CustodyStorage.sol";

contract FrozenBudgetTest is P85Flow {
    function _initialBond(uint256) internal pure override returns (uint256) {
        return 100 * UCT;
    }

    function _case(uint64 epoch, uint64 round, bytes32 exposure) private returns (bytes32) {
        Evidence.VoteHeader memory h =
            Evidence.VoteHeader(NETWORK, 1, compressed(rootPk(1)), epoch, round);
        Evidence.SignedVote memory a = rootVote(h, keccak256("A"), rootPk(1));
        Evidence.SignedVote memory b = rootVote(h, keccak256("B"), rootPk(1));
        vm.prank(reporter);
        return evidence.submitEvidence(h, a, b, exposure);
    }

    function test_oldOffenceHoldsTheIncreasedBondUntilSettlementAndClaim() public {
        uint64 id = gid(1);
        vm.deal(vm.addr(ownerPk(1)), 100 * UCT);
        vm.prank(vm.addr(ownerPk(1)));
        custody.topUp{value: 100 * UCT}(id, 1, 100 * UCT);
        reachMaturable(1);
        bytes32 offence = _case(1, 10, genesisExposure(1));
        uint256[] memory lots = lotsOf(id);
        clock(3_000, 5_000);
        vm.expectRevert(CustodyStorage.EvidenceHoldPending.selector);
        matureOne(lots[0]);
        assertEq(evidence.settleEvidence(offence, lots), UCT);
        matureOne(lots[0]);
        address wd = vm.addr(wdPk(1));
        assertEq(creditOf(wd), 199 * UCT);
        assertEq(creditOf(reporter), UCT / 10);
        assertEq(creditOf(treasury), 9 * UCT / 10);
        uint256 before = address(custody).balance;
        vm.prank(wd);
        custody.claim(199 * UCT, wd);
        vm.prank(reporter);
        custody.claim(UCT / 10, reporter);
        vm.prank(treasury);
        custody.claim(9 * UCT / 10, treasury);
        assertEq(before - address(custody).balance, 200 * UCT);
        assertEq(custody.totalCredits(), 0);
        assertEq(address(custody).balance, custody.totalEncumbered());
    }

    function test_frozenBudgetsShareOneCapInEverySettlementOrder() public {
        uint64 id = gid(1);
        vm.deal(vm.addr(ownerPk(1)), 100 * UCT);
        vm.prank(vm.addr(ownerPk(1)));
        custody.topUp{value: 100 * UCT}(id, 1, 100 * UCT);
        handoffExcluding(0);
        bytes32[8] memory cases;
        for (uint64 i; i < 8; ++i) {
            cases[i] = i < 5
                ? _case(1, 10 + i, genesisExposure(1))
                : _case(2, 100 + i, exposureID(ASG_J, id));
            assertEq(evidence.caseInfo(cases[i]).budget, i < 5 ? UCT : 2 * UCT);
        }
        vm.deal(vm.addr(ownerPk(1)), UCT);
        vm.prank(vm.addr(ownerPk(1)));
        vm.expectRevert(CustodyStorage.IdentityExcluded.selector);
        custody.topUp{value: UCT}(id, 1, 200 * UCT);
        uint256[] memory lots = new uint256[](1);
        lots[0] = lotOf(id);
        // Cases with the same budget are interchangeable. Choose the three 2 UCT slots.
        uint256 orders;
        for (uint256 a; a < 6; ++a) {
            for (uint256 b = a + 1; b < 7; ++b) {
                for (uint256 c = b + 1; c < 8; ++c) {
                    uint256 snapshot = vm.snapshotState();
                    uint256 small;
                    uint256 large = 5;
                    uint256 total;
                    for (uint256 i; i < 8; ++i) {
                        uint256 index = i == a || i == b || i == c ? large++ : small++;
                        total += evidence.settleEvidence(cases[index], lots);
                    }
                    assertEq(total, 10 * UCT);
                    assertEq(lotv(lots[0]).remaining, 190 * UCT);
                    assertEq(evidence.pendingHolds(lots[0]), 0);
                    assertConserved();
                    assertTrue(vm.revertToStateAndDelete(snapshot));
                    ++orders;
                }
            }
        }
        assertEq(orders, 56);
    }
}
