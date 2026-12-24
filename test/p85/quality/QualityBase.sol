// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import "../../../src/p85/quality/QualityTypes.sol";
import {
    QualitySelectionEngine,
    QualitySelection
} from "../../../src/p85/quality/QualitySelection.sol";
import {Service} from "../../../src/p85/quality/Service.sol";
import {Limits} from "../../../src/p85/quality/Limits.sol";

abstract contract QualityBase is Test {
    QualitySelectionEngine internal engine;

    struct Input {
        PolicySpec p;
        Seat[] old;
        Queue q;
        Gate gate;
        QualityEvidence e;
    }

    function setUp() public virtual {
        engine = new QualitySelectionEngine();
    }

    function policy(bool main) internal pure returns (PolicySpec memory p) {
        p.policyId = 1;
        p.profile = main ? 2 : 1;
        p.moduleTag = bytes32("PoS");
        p.economicDigest = bytes32("fixture");
        p.turns = main ? 64 : 8;
        p.turnMin = p.turns / 2;
        p.collectorMin = p.turnMin;
        p.horizonFactor = 2;
        p.gapFactor = 4;
        p.gapOffset = 4;
        p.regular = main ? Interval(302400, 604800) : Interval(600, 1200);
        p.emergencyMin = Interval(p.regular.rounds, p.regular.ucSeconds);
        p.minSeats = 4;
        p.maxSeats = 16;
        p.maxOffers = 20;
        p.maxLots = 1;
        p.bondUnit = 1;
        p.minBond = 1;
        p.maxVotingStake = type(uint128).max;
        p.maxVotes = 65536;
        p.shareCap = Rate(1, 4);
        p.poorRate = Rate(1, 2);
        p.healthyRate = Rate(7, 8);
        p.turnover = Rate(1, 4);
        p.otherPoorMax = 1;
        p.routineDistance = Rate(1, 2);
        p.repairDistance = Rate(2, 3);
        p.firstExclusion = 2;
        p.maxExclusion = 8;
        p.newcomerDeferral = 1;
    }

    function sample(uint256 n, uint256 count, bool main) internal pure returns (Input memory x) {
        x.p = policy(main);
        x.old = new Seat[](n);
        x.q.offers = new Offer[](count);
        x.e = QualityEvidence(
            bytes32("origin"),
            bytes32("TR"),
            bytes32("stats"),
            100,
            x.p.profile,
            1,
            1,
            99,
            bytes32("O"),
            uint8(n),
            uint16(n * x.p.turns),
            uint64(n),
            0,
            new QualityRow[](n)
        );
        x.gate = Gate(
            true,
            2,
            0,
            x.e.assignmentDigest,
            x.e.trHash,
            1,
            1,
            100,
            x.p.profile,
            uint8(n),
            Clock(500000, 1000000),
            keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p))
        );
        for (uint256 i; i < count; ++i) {
            Offer memory o = x.q.offers[i];
            o.id = uint64(i + 1);
            o.generation = 1;
            o.principal = 1;
            o.eligible = true;
            o.bindingRef = keccak256(abi.encode(i));
            o.completeAt = Position(10, uint32(i));
            if (i >= n) continue;
            Seat memory a = x.old[i];
            o.bindingRef = keccak256(
                abi.encode(a.rootNodeWord, a.rootKeyHash, a.evmNodeWord, a.evmKeyHash, a.payee)
            );
            a.id = o.id;
            a.generation = 1;
            a.weight = 1;
            a.rawWeight = 1;
            a.principal = 1;
            uint8 l = x.p.turns;
            x.e.rows[i] = QualityRow(x.e.samples, 1, 1, 1, 1, l, l, 0, l, l);
        }
    }

    function callEngine(Input memory x) internal view returns (Decision memory d, uint256 trials) {
        return engine.select(x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, 0, 0, x.q.excluded, 0);
    }

    function choose(Input memory x) internal view returns (Decision memory d) {
        (d,) = callEngine(x);
    }
}
