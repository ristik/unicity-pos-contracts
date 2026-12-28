// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {RewardsBase} from "./Rewards.t.sol";
import {Evidence} from "../../src/p85/Evidence.sol";
import {RewardPool} from "../../src/p85/RewardPool.sol";
import {RecordKind, RecoveryAckData} from "../../src/p85/P85Types.sol";

/// @notice A member with an accepted proof earns nothing for an interval that ends after the progress of the acceptance. Its share stays
/// in `available`, the others' shares do not change, earlier credits stay claimable, and closing early or late gives the same credits.
/// The genesis committee is four members of weight 10; the rate is 1 UCT per 1,000 progress units.
contract RewardsExcludedTest is RewardsBase {
    /// @dev Two conflicting root votes of genesis member i in the round that ends at the current progress.
    function _prove(uint256 i) internal {
        _proveRound(i, roots.progress() + 1);
    }

    function _proveRound(uint256 i, uint64 round) internal {
        Evidence.VoteHeader memory h =
            Evidence.VoteHeader(NETWORK, 1, compressed(rootPk(i)), 1, round);
        Evidence.SignedVote memory a = rootVote(h, keccak256("A"), rootPk(i));
        Evidence.SignedVote memory b = rootVote(h, keccak256("B"), rootPk(i));
        bytes32 exposure = genesisExposure(i);
        vm.prank(reporter);
        evidence.submitEvidence(h, a, b, exposure);
    }

    /// @dev The exact return over a J (members 0 to 2) reserved earlier: a new J cannot contain a member with an accepted proof.
    function _recovered(uint64 jOffset, uint64 kOffset) internal {
        pushRecord(
            RecordKind.RecoveryAck,
            abi.encode(
                RecoveryAckData(
                    RES_J, ASG_K, jOffset, jOffset + 1, jOffset + 50, kOffset, kOffset + 1, 3, 3
                )
            )
        );
        applyAll();
    }

    function test_anAcceptedProofEndsRewardsAndTheShareStaysAvailable() public {
        clock(1_000, 10);
        pool.closeInterval();
        clock(1_500, 20);
        _prove(3);
        assertEq(evidence.excludedFrom(gid(3)), 1_501);
        assertEq(evidence.excludedFrom(gid(0)), 0);
        clock(2_000, 30);
        (,, uint256 budget) = pool.closeInterval();
        assertEq(budget, 1 ether, "the budget does not depend on the exclusion");
        assertEq(pool.credits(payee(3)), 0.25 ether, "only the interval before the proof");
        for (uint256 i; i < 3; ++i) {
            assertEq(pool.credits(payee(i)), 0.5 ether, "the others gain nothing");
        }
        assertEq(pool.available(), REWARD_FUNDING - 1.75 ether, "the unpaid share is available");
        vm.prank(payee(3));
        pool.claim(0.25 ether, payable(payee(3)));
        assertEq(payee(3).balance, 0.25 ether, "the earlier credit is still paid");
        _conserved();
    }

    function test_anIntervalThatEndedBeforeTheProofIsPaidHoweverLateItIsClosed() public {
        clock(2_000, 10);
        pool.closeInterval(); // one of the two due intervals, the other one after the proof
        _prove(3); // at exactly the end of [1000, 2000)
        clock(2_999, 20);
        _prove(2); // one unit before the end of [2000, 3000)
        clock(3_000, 30);
        assertEq(_drain(), 2);
        assertEq(pool.credits(payee(2)), 0.5 ether);
        assertEq(pool.credits(payee(3)), 0.5 ether, "[0,1000) and [1000,2000)");
        assertEq(pool.credits(payee(0)), 0.75 ether);
        _conserved();
    }

    function test_aLaterProofDoesNotMoveTheFirstOne() public {
        clock(900, 10);
        _proveRound(3, 100);
        clock(1_100, 20);
        _proveRound(3, 200);
        assertEq(evidence.excludedFrom(gid(3)), 901);
        assertTrue(evidence.excluded(gid(3)));
        _drain();
        assertEq(pool.credits(payee(3)), 0, "[0,1000) ends after the first proof");
    }

    function test_severalAndAllMembersExcluded() public {
        clock(500, 10);
        _prove(1);
        _prove(2);
        clock(1_500, 20);
        _prove(0);
        _prove(3);
        clock(2_000, 30);
        assertEq(_drain(), 2);
        assertEq(pool.credits(payee(0)), 0.25 ether);
        assertEq(pool.credits(payee(1)), 0);
        assertEq(pool.credits(payee(2)), 0);
        assertEq(pool.credits(payee(3)), 0.25 ether);
        assertEq(pool.nextStart(), 2_000, "an interval that pays nobody still closes");
        assertEq(pool.available(), REWARD_FUNDING - 0.5 ether);
        _conserved();
    }

    function test_anExactReturnPaysTheExcludedMemberNothing() public {
        reserve(RES_J, ASG_J, allExcept(3), 1);
        clock(500, 10);
        _prove(0); // a member of G, J and K
        _prove(3); // a member of G and K, left out of J
        _recovered(500, 700);
        _advanceAll();
        clock(2_000, 20);
        assertEq(_drain(), 4, "[0,500) G, [500,700) J, [700,1000) K, [1000,2000) K");
        assertEq(pool.credits(payee(0)), 0.5 ether / 4, "G's interval ended with the proof");
        assertEq(pool.credits(payee(3)), 0.5 ether / 4);
        assertEq(pool.credits(payee(1)), 0.5 ether / 4 + 0.2 ether / uint256(3) + 1.3 ether / 4);
        _conserved();
    }

    function test_aProofAgainstAMemberThatAlreadyLeftChangesNoCredit() public {
        clock(40, 10);
        _handoff(3, 100);
        clock(900, 20);
        _proveRound(3, 50);
        clock(1_000, 30);
        _advanceAll();
        assertEq(_drain(), 2);
        assertEq(pool.credits(payee(3)), 0.025 ether, "[0,100) ended before the proof");
        assertEq(pool.credits(payee(0)), 0.025 ether + 0.3 ether);
        _conserved();
    }

    // --- property --------------------------------------------------------------------------------

    struct Run {
        RewardPool eager;
        RewardPool lazy;
        uint256 funding;
        uint256 paid;
        uint256[4] claimed;
        uint64[4] accepted; // progress of the first proof, max while none
        uint64 j;
        uint64 k;
        uint64 now_;
    }

    function _sweep(RewardPool p) internal {
        while (p.recordCursor() < roots.recordCount()) {
            p.advanceRecords(2);
        }
        while (true) {
            try p.closeInterval() {}
            catch {
                return;
            }
        }
    }

    /// @dev Over random clocks, proofs, claims, funding and one exact return: a pool closed at every step and one closed only at the end credit
    /// the same amounts, every credit follows the rule recomputed here, and funding = paid + outstanding + available after every step.
    function testFuzz_creditsFollowTheRuleInAnyOrderOfCalls(uint256 seed, uint96 funding) public {
        Run memory r;
        r.funding = bound(funding, 0, 8 ether);
        vm.deal(address(this), 2 * r.funding);
        r.eager = _newPool(r.funding);
        r.lazy = _newPool(r.funding);
        (r.j, r.k) = (type(uint64).max, type(uint64).max);
        for (uint256 i; i < 4; ++i) {
            r.accepted[i] = type(uint64).max;
        }
        reserve(RES_J, ASG_J, allExcept(3), 1);
        uint256 returnAt = seed % 12;
        for (uint256 s; s < 12; ++s) {
            seed = uint256(keccak256(abi.encode(seed)));
            // half of the steps land on a grid point, the place where an off-by-one would show
            r.now_ = seed & 1 == 0
                ? (r.now_ / 1_000 + 1) * 1_000
                : r.now_ + 1 + uint64((seed >> 8) % 900);
            clock(r.now_, 10 * r.now_);
            uint256 who = (seed >> 32) % 4;
            if ((seed >> 40) % 3 == 0) {
                _prove(who);
                if (r.accepted[who] == type(uint64).max) r.accepted[who] = r.now_;
            }
            if (s == returnAt) {
                r.j = r.now_ + uint64((seed >> 48) % 300);
                r.k = r.j + uint64((seed >> 64) % 1_500);
                _recovered(r.j, r.k);
            }
            _sweep(r.eager);
            uint256 credit = r.eager.credits(payee(who)) / 2;
            if (credit != 0) {
                vm.prank(payee(who));
                r.eager.claim(credit, payable(payee(who)));
                r.claimed[who] += credit;
                r.paid += credit;
            }
            assertEq(r.funding, r.paid + r.eager.totalCredits() + r.eager.available());
            assertEq(address(r.eager).balance, r.eager.accounted());
        }
        while (r.lazy.recordCursor() < roots.recordCount()) {
            r.lazy.advanceRecords(2);
        }
        _checkEachInterval(r);
        assertEq(r.lazy.nextStart(), r.eager.nextStart());
        assertEq(r.lazy.available(), r.eager.available());
        for (uint256 i; i < 4; ++i) {
            assertEq(r.lazy.credits(payee(i)), r.eager.credits(payee(i)) + r.claimed[i]);
        }
    }

    function _newPool(uint256 value) internal returns (RewardPool) {
        return new RewardPool{value: value}(
            address(roots), address(custody), address(election), address(gov), GENESIS_ASSIGNMENT
        );
    }

    function _checkEachInterval(Run memory r) internal {
        while (true) {
            uint256[4] memory before_;
            for (uint256 i; i < 4; ++i) {
                before_[i] = r.lazy.credits(payee(i));
            }
            try r.lazy.closeInterval() returns (uint64 a, uint64 b, uint256 budget) {
                bool ofJ = a >= r.j && a < r.k; // member 3 is not in J
                for (uint256 i; i < 4; ++i) {
                    uint256 share = budget / (ofJ ? 3 : 4);
                    if ((ofJ && i == 3) || b > r.accepted[i]) share = 0;
                    assertEq(r.lazy.credits(payee(i)) - before_[i], share);
                }
                assertEq(r.funding, r.lazy.totalCredits() + r.lazy.available());
            } catch {
                return;
            }
        }
    }
}
