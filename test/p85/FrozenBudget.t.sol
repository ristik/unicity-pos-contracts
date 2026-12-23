// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {P85Flow} from "./P85Flow.sol";
import {Evidence} from "../../src/p85/Evidence.sol";

contract FrozenBudgetTest is P85Flow {
    function _initialBond(uint256) internal pure override returns (uint256) {
        return 200 * UCT;
    }

    function _case(uint64 epoch, uint64 round, bytes32 exposure) private returns (bytes32) {
        Evidence.VoteHeader memory h =
            Evidence.VoteHeader(NETWORK, 1, compressed(rootPk(1)), epoch, round);
        Evidence.SignedVote memory a = rootVote(h, keccak256("A"), rootPk(1));
        Evidence.SignedVote memory b = rootVote(h, keccak256("B"), rootPk(1));
        vm.prank(reporter);
        return evidence.submitEvidence(h, a, b, exposure);
    }

    function test_frozenBudgetsShareOneCapInEverySettlementOrder() public {
        uint64 id = gid(1);
        handoffExcluding(0);
        // Model the earlier snapshot independently of the 200 UCT now on this single lot.
        vm.mockCall(
            address(custody),
            abi.encodeCall(custody.assignmentPrincipal, (GENESIS_ASSIGNMENT, id)),
            abi.encode(100 * UCT)
        );
        bytes32[8] memory cases;
        for (uint64 i; i < 8; ++i) {
            cases[i] = i < 5
                ? _case(1, 10 + i, genesisExposure(1))
                : _case(2, 100 + i, exposureID(ASG_J, id));
            assertEq(evidence.caseInfo(cases[i]).budget, i < 5 ? UCT : 2 * UCT);
        }
        vm.clearMockedCalls();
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
