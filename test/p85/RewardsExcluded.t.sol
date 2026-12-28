// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {RewardsBase} from "./Rewards.t.sol";
import {Evidence} from "../../src/p85/Evidence.sol";
import {RewardPool} from "../../src/p85/RewardPool.sol";
import {RecordKind, RecoveryAckData} from "../../src/p85/P85Types.sol";

/// @notice A member with an accepted proof earns nothing for an interval that ends after the time of the acceptance. Its share stays
/// in `available`, the others' shares do not change, earlier credits stay claimable, and closing early or late gives the same credits.
/// The genesis committee is four members of weight 10; the rate is 1 UCT per 1,000 certified seconds.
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

    /// @dev The exact return, now, over a J (members 0 to 2) reserved earlier: a new J cannot contain a member with an accepted proof.
    function _recovered() internal {
        pushRecord(
            RecordKind.RecoveryAck,
            abi.encode(RecoveryAckData(RES_J, ASG_K, 500, 501, 550, 700, 701, 3, 3))
        );
        applyAll();
    }

    function test_anAcceptedProofEndsRewardsAndTheShareStaysAvailable() public {
        _at(1_000);
        pool.closeInterval();
        _at(1_500);
        _prove(3);
        assertEq(evidence.excludedFrom(gid(3)), 1_501);
        assertEq(evidence.excludedFrom(gid(0)), 0);
        _at(2_000);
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
        _at(2_000);
        pool.closeInterval(); // one of the two due intervals, the other one after the proof
        _prove(3); // at exactly the end of [1000, 2000)
        _at(2_999);
        _prove(2); // one second before the end of [2000, 3000)
        _at(3_000);
        assertEq(_drain(), 2);
        assertEq(pool.credits(payee(2)), 0.5 ether);
        assertEq(pool.credits(payee(3)), 0.5 ether, "[0,1000) and [1000,2000)");
        assertEq(pool.credits(payee(0)), 0.75 ether);
        _conserved();
    }

    function test_aLaterProofDoesNotMoveTheFirstOne() public {
        _at(900);
        _proveRound(3, 1_700);
        _at(1_100);
        _proveRound(3, 2_100);
        assertEq(evidence.excludedFrom(gid(3)), 901);
        assertTrue(evidence.excluded(gid(3)));
        _drain();
        assertEq(pool.credits(payee(3)), 0, "[0,1000) ends after the first proof");
    }

    function test_severalAndAllMembersExcluded() public {
        _at(500);
        _prove(1);
        _prove(2);
        _at(1_500);
        _prove(0);
        _prove(3);
        _at(2_000);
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
        _at(500);
        _prove(0); // a member of G, J and K
        _prove(3); // a member of G and K, left out of J
        _recovered();
        _advanceAll();
        _at(2_000);
        assertEq(_drain(), 3, "[0,500) G, [500,1000) K, [1000,2000) K");
        assertEq(pool.credits(payee(0)), 0.5 ether / 4, "G's interval ended with the proof");
        assertEq(pool.credits(payee(3)), 0.5 ether / 4);
        assertEq(pool.credits(payee(1)), 0.5 ether);
        _conserved();
    }

    function test_aProofAgainstAMemberThatAlreadyLeftChangesNoCredit() public {
        _at(100);
        _handoff(3);
        _at(400);
        _proveRound(3, 50);
        _at(1_000);
        _advanceAll();
        assertEq(_drain(), 2);
        assertEq(pool.credits(payee(3)), 0.025 ether, "[0,100) ended before the proof");
        assertEq(pool.credits(payee(0)), 0.025 ether + 0.3 ether);
        _conserved();
    }

    /// @dev Several rounds in the second 1000. An interval that ends at 1000 covers earlier seconds only: it is paid whether it is closed
    /// before or after a proof accepted in that second, and the next interval is unpaid.
    function test_aProofInTheSecondAnIntervalEnds() public {
        vm.deal(address(this), 10 ether);
        RewardPool eager = _newPool(5 ether);
        RewardPool lazy = _newPool(5 ether);
        clock(1_990, 1_000);
        eager.closeInterval();
        clock(1_991, 1_000);
        _prove(3);
        clock(1_992, 1_000);
        lazy.closeInterval();
        assertEq(eager.credits(payee(3)), 0.25 ether);
        assertEq(lazy.credits(payee(3)), 0.25 ether);
        _at(2_000);
        eager.closeInterval();
        lazy.closeInterval();
        assertEq(eager.credits(payee(3)), 0.25 ether);
        assertEq(lazy.credits(payee(3)), 0.25 ether);
        assertEq(eager.available(), lazy.available());
    }

    /// @dev A proof accepted when the chain runs again after a standstill: the grid intervals that ended before it are paid.
    function test_aProofAfterAStandstill() public {
        clock(1_000, 500);
        clock(1_001, 5_500);
        _prove(3);
        _at(6_000);
        assertEq(_drain(), 6);
        assertEq(pool.credits(payee(3)), 5 * 0.25 ether);
        assertEq(pool.credits(payee(0)), 6 * 0.25 ether);
        _conserved();
    }

    // --- property --------------------------------------------------------------------------------

    struct Run {
        RewardPool eager;
        RewardPool lazy;
        uint256 funding;
        uint256 paid;
        uint256[4] claimed;
        uint64[4] accepted; // time of the first proof, max while none
        uint64 now_;
        uint64 round;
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
        for (uint256 i; i < 4; ++i) {
            r.accepted[i] = type(uint64).max;
        }
        reserve(RES_J, ASG_J, allExcept(3), 1);
        uint256 returnAt = seed % 12;
        for (uint256 s; s < 12; ++s) {
            seed = uint256(keccak256(abi.encode(seed)));
            // half of the steps land on a grid point, the place where an off-by-one would show, and some stay in the same second
            if (seed & 1 == 0) r.now_ = (r.now_ / 1_000 + 1) * 1_000;
            else if ((seed >> 1) % 4 != 0) r.now_ += uint64((seed >> 8) % 2_500);
            r.round += 1 + uint64((seed >> 20) % 400);
            clock(r.round, r.now_);
            uint256 who = (seed >> 32) % 4;
            if ((seed >> 40) % 3 == 0) {
                _prove(who);
                if (r.accepted[who] == type(uint64).max) r.accepted[who] = r.now_;
            }
            if (s == returnAt) _recovered();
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
            address(roots), address(custody), address(gov), GENESIS_ASSIGNMENT
        );
    }

    function _checkEachInterval(Run memory r) internal {
        while (true) {
            uint256[4] memory before_;
            for (uint256 i; i < 4; ++i) {
                before_[i] = r.lazy.credits(payee(i));
            }
            // G and K are the same four members; J, without member 3, owns the empty interval between them
            try r.lazy.closeInterval() returns (uint64, uint64 b, uint256 budget) {
                for (uint256 i; i < 4; ++i) {
                    uint256 share = b > r.accepted[i] ? 0 : budget / 4;
                    assertEq(r.lazy.credits(payee(i)) - before_[i], share);
                }
                assertEq(r.funding, r.lazy.totalCredits() + r.lazy.available());
            } catch {
                return;
            }
        }
    }
}
