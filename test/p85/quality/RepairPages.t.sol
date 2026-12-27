// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import "./QualityBase.sol";

contract RepairPagesTest is QualityBase {
    function _eleven() private pure returns (Input memory x) {
        x = sample(11, 14, false);
        x.p.maxVotingStake = 2;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        for (uint256 i; i < 6; ++i) {
            x.old[i].principal = x.q.offers[i].principal = 2;
            x.old[i].weight = x.old[i].rawWeight = 2;
        }
        x.e.collectorWeight = 17;
        x.q.offers[11].principal = 3;
        x.q.offers[12].principal = 2;
        x.q.offers[0].eligible = false;
        x.q.offers[2].eligible = false;
        // The two heavy departures are strict, for different reasons.
        // Neither the bare exclusion nor governance spends the old allowance.
        x.q.excluded = 5;
        x.q.removals = new ChangeRef[](1);
        x.q.removals[0] = ChangeRef(1, 2, 1, 1, bytes32("remove"));
        for (uint256 i; i < 3; ++i) {
            x.e.rows[i == 2 ? 6 : i] = QualityRow(0, 0, 1, 0, 1, 8, 0, 17, 8, 0);
        }
    }

    function _page(Input memory x, uint176 work)
        private
        view
        returns (Decision memory d, uint176 next, uint256 trials)
    {
        (Classes memory c,) = Service.classify(x.old, x.e, x.p);
        (uint128 done, uint16 r, uint16 e) = QualitySelection.reopen(work, 0, 0, c.silent);
        (d, trials) = engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, 0, 0, 4, done);
        assertLe(trials, 33);
        next = QualitySelection.progress(d.resume, d.classes.silent, r, e, d.mode);
    }

    function test_thirdSilentFitsBeyondFirstPage() public view {
        Input memory x = _eleven();
        (Decision memory d, uint176 work, uint256 n) = _page(x, 0);
        assertEq(uint8(d.mode), uint8(Mode.EmergencyRepair));
        assertEq(n, 32);
        assertEq(d.primary.length, 0);
        assertEq(d.resume, uint128(3) << 112);
        (d, work, n) = _page(x, work);
        assertEq(n, 12); // 24 completed trials on page one, 11 plus final check on page two
        assertEq(d.primary.length, 10);
        assertEq(d.departures[6], 4);
        assertEq(work, 0);

        // The unpaged profile tries the same removal after both strict
        // departures fail. No incoming bid fits the emergency reserve.
        x.p.maxVotingStake = type(uint128).max;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        (Decision memory single,) =
            engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, 0, 0, 4, 0);
        assertEq(single.resume, 0);
        assertEq(abi.encode(d.primary), abi.encode(single.primary));
        assertEq(abi.encode(d.departures), abi.encode(single.departures));
    }

    function test_alternatingModesWithRepeatedSilence() public view {
        Input memory repair = _eleven();
        Input memory routine = _eleven();
        for (uint256 i; i < 3; ++i) {
            routine.e.rows[i == 2 ? 6 : i] = QualityRow(88, 1, 1, 1, 1, 8, 8, 0, 8, 8);
        }
        // Never install a result. Always use the same roster, as after a failed handover.
        uint176 work = 0;
        uint256 repairs = 0;
        uint256 since = 0;
        for (uint256 round; round < 96; ++round) {
            bool emergency = round % 2 == 0;
            (Decision memory d, uint176 next,) = _page(emergency ? repair : routine, work);
            work = next;
            if (emergency) {
                assertEq(uint8(d.mode), uint8(Mode.EmergencyRepair));
                ++since;
                assertLe(since, 3);
                if (d.primary.length != 0) {
                    assertEq(d.departures[6], 4);
                    ++repairs;
                    since = 0;
                }
            } else {
                assertEq(uint8(d.mode), uint8(Mode.Routine));
            }
        }
        assertGe(repairs, 16);
    }

    function test_reopeningIsLocalAndCannotRecycleTheRetry() public pure {
        uint128 all = type(uint128).max;
        uint176 work = QualitySelection.progress(all, 0, 0, 0, Mode.Routine);
        (uint128 done, uint16 r, uint16 e) = QualitySelection.reopen(work, 2, 4, 8);
        assertEq(done, QualitySelection.remaining(all, 2, 4 | 8));
        assertEq(r, 8);
        assertEq(e, 8);
        work = QualitySelection.progress(all, 0, r, e, Mode.Routine);
        (done,,) = QualitySelection.reopen(work, 0, 0, 8);
        assertEq(done, all);
        // Reopening the inactive sweep's last seat does not finish it.
        work = QualitySelection.progress(1, 0, r, e, Mode.Routine);
        (,, e) = QualitySelection.reopen(work, 0, 0, 8);
        assertEq(e, 8);
        work = QualitySelection.progress(1, 0, r, e, Mode.EmergencyRepair);
        (,, e) = QualitySelection.reopen(work, 0, 0, 8);
        assertEq(e, 0);
    }

    function test_sixFailedDeparturesFinishSeventyTwoTrials() public view {
        // W=19, F=6. Alternate installed-only consent and live offers so
        // adjacent silent members cannot reuse a failed trial. Each has
        // 2+2+1 awards and a shrink, both with and without the proven cut.
        Input memory x = sample(14, 17, false);
        x.p.maxVotingStake = 2;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        for (uint256 i; i < 5; ++i) {
            x.old[i].principal = x.q.offers[i].principal = 2;
            x.old[i].weight = x.old[i].rawWeight = 2;
        }
        x.e.collectorWeight = 19;
        x.q.offers[14].principal = 3;
        x.q.offers[15].principal = 2;
        x.q.offers[2].eligible = false;
        x.q.excluded = 4;
        for (uint256 i = 5; i < 11; ++i) {
            x.q.offers[i].eligible = i % 2 == 0;
            x.e.rows[i] = QualityRow(0, 0, 1, 0, 1, 8, 0, 19, 8, 0);
        }
        uint176 work = 1;
        for (uint256 i; i < 3; ++i) {
            (Decision memory d, uint176 next, uint256 trials) = _page(x, work);
            assertEq(uint8(d.mode), uint8(Mode.EmergencyRepair));
            assertEq(trials, i == 2 ? 24 : 32);
            assertEq(d.primary.length, 0);
            assertEq(d.resume >> 112, i == 0 ? 96 : i == 1 ? 480 : 0);
            assertEq(d.resume & 1, 1);
            work = next;
        }
    }
}
