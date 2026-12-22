// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {QualityBase} from "../../p85/quality/QualityBase.sol";
import {Decision} from "../../../src/p85/quality/QualityTypes.sol";

/// A newcomer with few votes shrinks the total, so the remaining members' share grows.
/// Keep the voluntary exit pending if existing members would exceed the new F.
contract CappedR2 is QualityBase {
    function _run(uint256 bid) internal returns (uint256 mal, uint256 fault) {
        uint8[7] memory v = [100, 100, 90, 90, 87, 116, 117];
        Input memory x = sample(7, 8, false);
        uint256 total;
        for (uint256 i; i < 7; ++i) {
            x.old[i].principal = x.q.offers[i].principal = v[i];
            x.old[i].rawWeight = x.old[i].weight = v[i];
            total += v[i];
        }
        x.e.collectorWeight = uint64(total);
        x.q.offers[7].principal = bid;
        x.q.offers[0].exitPending = true;
        assertLe(
            uint256(v[5]) + v[6], (total - 1) / 3, "premise: two members within the tolerated share"
        );
        (Decision memory d,) = engine.select(
            x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, uint16(0), uint16(0), 0, 0
        );
        assertEq(d.departures[0] != 0, bid == 100);
        uint256 w;
        for (uint256 i; i < d.primary.length; ++i) {
            w += d.primary[i].weight;
            uint256 k = d.primary[i].offerIndex;
            if (k == 5 || k == 6) mal += d.primary[i].weight;
        }
        fault = (w - 1) / 3;
        emit log_named_uint("seats", d.primary.length);
        emit log_named_uint("total votes", w);
        emit log_named_uint("two members", mal);
        emit log_named_uint("tolerated", fault);
    }

    function test_k1_sameSizeNewcomer() public {
        (uint256 m, uint256 f) = _run(100);
        assertLe(m, f);
    }

    function test_k1_oneVoteNewcomer() public {
        (uint256 m, uint256 f) = _run(1);
        assertLe(m, f);
    }

    /// Public genesis plus one 100 UCT entrant. The honest 200 UCT member leaves, one 100 UCT bid waits.
    function test_k2_publicSizes() public {
        Input memory x = sample(9, 10, false);
        x.p.maxVotingStake = 2;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        x.old[0].principal = x.q.offers[0].principal = 2;
        x.old[0].rawWeight = x.old[0].weight = 2;
        x.e.collectorWeight = 10;
        x.q.offers[0].exitPending = true;
        (Decision memory d,) = engine.select(
            x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, uint16(0), uint16(0), 0, 0
        );
        assertEq(d.departures[0], 0);
        uint256 w;
        for (uint256 i; i < d.primary.length; ++i) {
            w += d.primary[i].weight;
        }
        emit log_named_uint("seats", d.primary.length);
        emit log_named_uint("total votes", w);
        // three old one-vote members were within the tolerated share of 10
        assertLe(3, (w - 1) / 3);
    }
}
