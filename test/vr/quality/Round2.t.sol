// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {QualityRegistryBase} from "./QualityRegistry.t.sol";
import {RecordKind, RecoveryAckData} from "../../../src/p85/P85Types.sol";
import {Member} from "../../../src/vr/VRTypes.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {Gate, QualityEvidence, Seat} from "../../../src/p85/quality/QualityTypes.sol";

abstract contract R2 is QualityRegistryBase {
    mapping(uint64 => bool) poor;

    function _initialBond(uint256) internal view virtual override returns (uint256) {
        return 100 * UCT;
    }

    function _exclude(uint64 id) internal {
        vm.mockCall(address(evidence), abi.encodeCall(evidence.excluded, (id)), abi.encode(true));
        vm.mockCall(
            address(evidence), abi.encodeCall(evidence.doubleSigned, (id)), abi.encode(true)
        );
    }

    function _bids(uint256 n, uint256 amount) internal {
        for (uint256 i; i < n; ++i) {
            Joiner memory j = _joinPos(amount);
            evmPkOf[j.id] = j.evmPk;
        }
    }

    function _fee() internal returns (uint64 id) {
        vm.prank(MULTISIG);
        id = vr.queue(VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE)));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
    }

    function _one() internal returns (uint8 r) {
        _advance(600, 1200);
        Gate memory g = gate();
        if (g.path < 2) emit log_named_uint("path", g.path);
        if (g.path == 2) {
            QualityEvidence memory e = sample(g);
            for (uint256 i; i < vr.committee().length; ++i) {
                if (poor[vr.committee()[i].id]) e.rows[i].evmSuccesses = 0;
            }
            r = consume(e);
        } else {
            r = _vrElect(ORIGIN);
        }
        emit log_named_uint("outcome", r);
        if (r == VRC.ELECT_RESERVED) {
            bytes32 rid = vr.openOutput();
            if (g.path == 2) assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
            _ackR2(rid);
            emit log_named_uint("seats", vr.committee().length);
        }
    }

    /// ack, then give the mocked root the new committee and epoch; a stalled module stays stalled over the Ack
    function _ackR2(bytes32 rid) internal {
        _advance(10, 10);
        lastH = 150 + progress;
        pushRecord(RecordKind.Ack, ackData(rid, lastH, 160 + progress, 161 + progress));
        _boundaryRecord(rid, false);
        // Deliver the predecessor closure as in PosSixteen. Without it
        // the mock leaks every term's lot references across elections.
        pushRecord(RecordKind.Closure, closureData(custody.lastAckedAssignment(), lastH, "prev"));
        while (vr.recordCursor() != roots.recordCount()) _vrApply(1);
        assertEq(_state(rid), VRC.OUT_ACKNOWLEDGED);
        (, uint64 root, uint64 shard,,) = quality.qualityAssignment();
        Member[] memory roster = vr.committee();
        bytes[] memory keys = new bytes[](roster.length);
        uint64[] memory votes = new uint64[](roster.length);
        for (uint256 i; i < roster.length; ++i) {
            keys[i] = vr.identity(roster[i].id).current.rootKey;
            votes[i] = roster[i].weight;
        }
        roots.installEpoch(root, 1, false, 0, 1, 0, keys, votes);
        roots.prepareQuality(ORIGIN, root, shard);
    }

    /// @dev The root returns to the acknowledged committee, and the mocked root installs it again.
    function _exactReturn(bytes32 rid) internal {
        (,,,, Seat[] memory before) = quality.qualityAssignment();
        _advance(10, 10);
        lastH = 150 + progress;
        pushRecord(
            RecordKind.Closure, closureData(custody.lastAckedAssignment(), lastH, "incumbent")
        );
        pushRecord(
            RecordKind.Closure, closureData(election.result(rid).assignmentID, lastH, "primary")
        );
        pushRecord(
            RecordKind.RecoveryAck,
            abi.encode(
                RecoveryAckData(
                    rid,
                    keccak256(abi.encode("returned", rid)),
                    progress + 5,
                    progress + 6,
                    lastH,
                    160 + progress,
                    161 + progress,
                    3,
                    3
                )
            )
        );
        _boundaryRecord(rid, true);
        while (vr.recordCursor() != roots.recordCount()) _vrApply(1);
        assertEq(_state(rid), VRC.OUT_RECOVERED);
        assertEq(vr.health(), VRC.HEALTHY);
        (, uint64 root, uint64 shard,, Seat[] memory carried) = quality.qualityAssignment();
        assertEq(abi.encode(before), abi.encode(carried));
        Member[] memory roster = vr.committee();
        bytes[] memory keys = new bytes[](roster.length);
        uint64[] memory votes = new uint64[](roster.length);
        for (uint256 i; i < roster.length; ++i) {
            keys[i] = vr.identity(roster[i].id).current.rootKey;
            votes[i] = roster[i].weight;
        }
        roots.installEpoch(root, 1, false, 0, 1, 0, keys, votes);
        roots.prepareQuality(ORIGIN, root, shard);
    }

    function _seated(uint64 id) internal view returns (bool) {
        for (uint256 i; i < vr.committee().length; ++i) {
            if (vr.committee()[i].id == id) return true;
        }
        return false;
    }

    function _until(uint64 id, uint256 rounds) internal returns (bool gone) {
        for (uint256 i; i < rounds && !gone; ++i) {
            _one();
            gone = !_seated(id);
        }
    }
}

contract SevenR2 is R2 {
    constructor() {
        genesisSize = 7;
    }

    function test_c1_excludedAlone() public {
        _bids(5, 100 * UCT);
        _exclude(1);
        assertTrue(_until(1, 3));
    }

    function test_c2_poorAlone() public {
        _bids(5, 100 * UCT);
        poor[2] = true;
        assertTrue(_until(2, 3));
    }

    function test_s1_excludedHealthyPlusPoor() public {
        _bids(5, 100 * UCT);
        uint64 id = _fee();
        _exclude(1);
        poor[2] = true;
        bool x = _until(1, 10);
        assertTrue(x, "excluded member still seated");
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }

    function test_s1b_sameAfterDeadline() public {
        _bids(5, 100 * UCT);
        uint64 id = _fee();
        _exclude(1);
        poor[2] = true;
        _advance(uint64(vr.activeModule().stallDeadline) + 1, 1200);
        bool x = _until(1, 10);
        assertTrue(x, "excluded member still seated");
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }

    function test_s2_largeBidsOnly() public {
        _bids(5, 200 * UCT);
        uint64 id = _fee();
        _exclude(1);
        bool x = _until(1, 10);
        assertTrue(x, "excluded member still seated");
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }

    function test_s2b_poolFilledByAttackerDisplacesHonest() public {
        _bids(1, 100 * UCT); // the honest suitable bid, first in line
        uint64 honest = uint64(7 + joinerCount);
        assertTrue(election.isIndexed(honest));
        _bids(13, 200 * UCT);
        emit log_named_uint("honest still listed", election.isIndexed(honest) ? 1 : 0);
        _exclude(1);
        uint64 id = _fee();
        bool x = _until(1, 10);
        assertTrue(x, "excluded member still seated");
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }

    function test_s2c_largeBidsNoExclusionFeeBinds() public {
        _bids(13, 200 * UCT);
        uint64 id = _fee();
        _one();
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }
}

contract EightR2 is R2 {
    constructor() {
        genesisSize = 8;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return (i == 0 ? 200 : 100) * UCT;
    }

    function test_r1_twoLight() public {
        _bids(5, 100 * UCT);
        _exclude(2);
        _exclude(3);
        assertTrue(_until(2, 3));
        assertTrue(_until(3, 3));
    }

    function test_r1b_twoLightLarger() public {
        _bids(5, 200 * UCT);
        _exclude(2);
        _exclude(3);
        assertTrue(_until(2, 3));
        assertTrue(_until(3, 3));
    }

    function test_r1c_applicantsLater() public {
        _exclude(2);
        _exclude(3);
        _one();
        _one();
        _bids(5, 100 * UCT);
        assertTrue((_until(2, 4) && _until(3, 4)), "offenders still seated");
    }

    function test_r1d_overdue() public {
        uint64 id = _fee();
        _exclude(2);
        _exclude(3);
        _advance(uint64(vr.activeModule().stallDeadline) + 1, 1200);
        _bids(5, 100 * UCT);
        assertTrue((_until(2, 5) && _until(3, 5)), "offenders still seated");
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }

    /// heavy offender leaves by a shrink, then one of the seven offends while the pool holds only large bids
    function test_s4_sequence() public {
        _bids(12, 200 * UCT);
        _exclude(1);
        assertTrue(_until(1, 4), "heavy member still seated");
        _exclude(2);
        assertTrue(_until(2, 10), "second offender still seated");
    }

    function test_s5_threeLightInTurn() public {
        _bids(5, 200 * UCT);
        for (uint64 i = 2; i < 6; ++i) {
            _exclude(i);
            assertTrue(_until(i, 6), "offender still seated");
        }
    }
}

contract FourR2 is R2 {
    constructor() {
        genesisSize = 4;
    }

    function test_r2_stallThenApplicants() public {
        _exclude(1);
        uint64 id = _fee();
        _advance(uint64(vr.activeModule().stallDeadline) + 1, 1200);
        _bids(5, 100 * UCT);
        assertTrue(_until(1, 4));
        assertEq(vr.change(id).state, VRC.CH_ACTIVE);
    }

    function test_s3_policyAlwaysFails() public {
        _bids(5, 100 * UCT);
        _exclude(1);
        uint64 id = _fee();
        for (uint256 i; i < 8; ++i) {
            _advance(600, 1200);
            Gate memory g = gate();
            emit log_named_uint("path", g.path);
            if (g.path == 2) {
                QualityEvidence memory e = sample(g);
                vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
                consume(e);
                vm.clearMockedCalls();
                _exclude(1);
            } else {
                _vrElect(ORIGIN);
                if (vr.openOutput() != 0) {
                    _ackR2(vr.openOutput());
                    break;
                }
            }
            emit log_named_uint("health", vr.health());
        }
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }

    function test_s3_control_noExclusion() public {
        uint64 id = _fee();
        for (uint256 i; i < 4 && vr.change(id).state != VRC.CH_ACTIVE; ++i) {
            _advance(600, 1200);
            Gate memory g = gate();
            emit log_named_uint("path", g.path);
            if (g.path == 2) {
                QualityEvidence memory e = sample(g);
                vm.mockCallRevert(ADAPTER, bytes(""), bytes("fault"));
                consume(e);
                vm.clearMockedCalls();
            } else {
                _vrElect(ORIGIN);
                if (vr.openOutput() != 0) _ackR2(vr.openOutput());
            }
        }
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }
}

contract SixR2 is R2 {
    constructor() {
        genesisSize = 6;
    }

    /// P3-1: stalled, only an exclusion is actionable
    function test_r3_exclusionOnly() public {
        vm.prank(MULTISIG);
        uint64 id = vr.queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(1)));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
        _advance(uint64(vr.activeModule().stallDeadline) + 1, 1);
        _advance(1, 1200);
        emit log_named_uint("path", gate().path);
        _exclude(2);
        emit log_named_uint("outcome", _vrElect(ORIGIN));
        if (vr.openOutput() != 0) _ackR2(vr.openOutput());
        for (uint256 i; i < 4; ++i) {
            _one();
        }
        emit log_named_uint("2 seated", _seated(2) ? 1 : 0);
        emit log_named_uint("1 seated", _seated(1) ? 1 : 0);
        emit log_named_uint("health", vr.health());
    }
}

contract SevenLimitsR2 is R2 {
    constructor() {
        genesisSize = 7;
    }

    function _limits() internal returns (uint64 id) {
        vm.prank(MULTISIG);
        id = vr.queue(VRC.K_COMMITTEE_LIMITS, abi.encode(uint32(8), uint32(8), uint32(16)));
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
        for (uint256 i; i < 2 && vr.change(id).state != VRC.CH_ACTIVE; ++i) {
            _one();
        }
        assertEq(vr.change(id).state, VRC.CH_ACTIVE);
    }

    function test_s6_control_growsWithoutExclusion() public {
        _limits();
        _bids(5, 100 * UCT);
        _one();
        emit log_named_uint("seats now", vr.committee().length);
    }

    function test_s6_raisedMinimumPlusExclusion() public {
        _limits();
        _bids(5, 100 * UCT);
        _exclude(1);
        uint64 id = _fee();
        bool x = _until(1, 10);
        assertTrue(x, "excluded member still seated");
        assertEq(vr.change(id).state, VRC.CH_ACTIVE, "governance change not applied");
    }
}

import {QualityBase} from "../../p85/quality/QualityBase.sol";
import {Decision} from "../../../src/p85/quality/QualityTypes.sol";

contract RebindR2 is QualityBase {
    function _rebind(Input memory x, uint256 i) internal view returns (Decision memory d) {
        x.q.offers[i].bindingRef = bytes32("staged");
        (d,) = engine.select(
            x.p, x.old, x.q, x.gate, x.e.origin, x.e, true, uint16(1 << i), uint16(1 << i), 0, 0
        );
    }

    function _heavy(uint256 n) internal pure returns (Input memory x) {
        x = sample(n, n, false);
        x.p.maxVotingStake = 2;
        x.gate.policyDigest = keccak256(abi.encode(keccak256("unicity.vr.policy.v1"), x.p));
        x.old[0].principal = x.q.offers[0].principal = 2;
        x.old[0].rawWeight = x.old[0].weight = 2;
        x.e.collectorWeight = uint64(n + 1);
    }

    function test_b1_heavyRebind() public {
        for (uint256 n = 7; n < 12; ++n) {
            Decision memory d = _rebind(_heavy(n), 0);
            assertEq(d.departures[0], 7);
            assertEq(d.primary[0].weight, n < 9 ? 1 : 2);
            emit log_named_uint(string.concat("heavy, seats ", vm.toString(n)), d.departures[0]);
            d = _rebind(_heavy(n), 1);
            emit log_named_uint("  light", d.departures[1]);
        }
    }

    function test_b2_poorSeatTakesTheOnlySlot() public {
        Input memory x = sample(7, 9, false);
        x.e.rows[3].evmSuccesses = 0;
        Decision memory d = _rebind(x, 1);
        emit log_named_uint("poor", d.departures[3]);
        emit log_named_uint("rebind", d.departures[1]);
    }

    function test_b3_unreplaceablePoorSeatBlocksRebind() public {
        Input memory x = sample(7, 7, false);
        x.e.rows[3].evmSuccesses = 0;
        Decision memory d = _rebind(x, 1);
        emit log_named_uint("poor", d.departures[3]);
        emit log_named_uint("rebind", d.departures[1]);
        emit log_named_uint("seats", d.primary.length);
    }
}
