// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {QualityRegistryBase} from "./QualityRegistry.t.sol";
import {ValidatorRegistry} from "../../../src/vr/ValidatorRegistry.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {QualityResult} from "../../../src/vr/Quality.sol";
import {Gate, Offer, QualityEvidence} from "../../../src/p85/quality/QualityTypes.sol";

abstract contract RegistryFeasibility is QualityRegistryBase {
    string internal constant FIXTURE = "test/p85/fixtures/registry-feasibility.json";

    function _initialBond(uint256) internal pure override returns (uint256) {
        return 100 * UCT;
    }

    function _schedule(uint8 kind, bytes memory payload) internal returns (uint64 id) {
        vm.prank(MULTISIG);
        id = vr.queue(kind, payload);
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        vr.execute(id);
    }
}

abstract contract RemovalClock is RegistryFeasibility {
    uint64 internal denominator;
    bool internal feasible;

    constructor(string memory row) {
        string memory data = vm.readFile(FIXTURE);
        genesisSize = vm.parseJsonUint(data, string.concat(row, ".seats"));
        denominator = uint64(vm.parseJsonUint(data, string.concat(row, ".denominator")));
        feasible = vm.parseJsonBool(data, string.concat(row, ".feasible"));
    }

    function _vrGenesis() internal override returns (ValidatorRegistry.Genesis memory g) {
        g = super._vrGenesis();
        g.distNum = 1;
        g.distDen = denominator;
    }

    function test_removalUsesBothClockEdgesAndNativeLimits() public {
        uint64 id = _schedule(VRC.K_FORCE_REMOVE, abi.encode(uint64(1)));
        uint64 start = vr.change(id).scheduledAt;
        uint64 deadline = vr.activeModule().stallDeadline;
        assertEq(deadline, 33368);
        uint256 snapshot = vm.snapshotState();
        _advance(deadline, 1200);
        assertEq(gate().path, 2, "progress must be strictly past the deadline");
        assertTrue(vm.revertToState(snapshot));
        _advance(deadline + 1, 1199);
        assertEq(gate().path, 2, "UC seconds have not elapsed");
        assertTrue(vm.revertToState(snapshot));
        _advance(deadline + 1, 1200);
        uint256 before = gasleft();
        Gate memory g = gate();
        emit log_named_uint("overdue gate gas", before - gasleft());
        assertEq(vr.change(id).scheduledAt, start);
        if (feasible) {
            assertEq(vr.health(), VRC.STALLED);
            assertEq(g.path, 3);
            assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
            assertEq(vr.change(id).state, VRC.CH_BOUND);
        } else {
            assertEq(vr.health(), VRC.HEALTHY);
            assertEq(g.path, 2);
            assertEq(consume(sample(g)), VRC.ELECT_NO_CANDIDATE);
            assertEq(vr.change(id).state, VRC.CH_SCHEDULED);
            assertEq(vr.change(id).scheduledAt, start);
        }
    }
}

contract RemovalTenTest is RemovalClock(".removals[0]") {}

contract RemovalNineTest is RemovalClock(".removals[1]") {}

contract RemovalSevenTest is RemovalClock(".removals[2]") {}

contract RemovalSixTest is RemovalClock(".removals[3]") {}

contract DeferredExitTest is RegistryFeasibility {
    function test_exitAndScheduledBoundary() public {
        _exit(".exits[0]");
    }

    function test_exitAlone() public {
        _exit(".exits[1]");
    }

    function test_exitWithMandatoryExclusion() public {
        _exit(".exits[2]");
    }

    function _exit(string memory row) private {
        string memory data = vm.readFile(FIXTURE);
        bool boundary = vm.parseJsonBool(data, string.concat(row, ".boundary"));
        bool excluded = vm.parseJsonBool(data, string.concat(row, ".excluded"));
        bool reserved = vm.parseJsonBool(data, string.concat(row, ".reserved"));
        vm.prank(vm.addr(ownerPk(0)));
        custody.requestRetirement(1);
        uint64 id = 0;
        if (boundary) {
            id = _schedule(
                VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE))
            );
        }
        if (excluded) {
            vm.mockCall(
                address(evidence), abi.encodeCall(evidence.excluded, (uint64(2))), abi.encode(true)
            );
        }
        _advance(600, 1200);
        uint8 result = consume(sample(gate()));
        assertEq(vr.health(), VRC.HEALTHY);
        if (reserved) {
            assertEq(result, VRC.ELECT_RESERVED);
            bytes32 rid = vr.openOutput();
            assertEq(vr.change(id).boundTo, rid);
            assertEq(_publishResult2(rid), VRC.PUB_PUBLISHED);
            _ackNext(rid);
            assertEq(vr.change(id).state, VRC.CH_ACTIVE);
        } else {
            assertEq(result, VRC.ELECT_NO_CANDIDATE);
            assertEq(vr.openOutput(), bytes32(0));
            if (boundary) assertEq(vr.change(id).state, VRC.CH_SCHEDULED);
        }
        assertEq(vr.committee().length, 4);
        (, Offer memory o,) = quality.qualityOffer(1);
        assertTrue(o.exitPending && o.eligible);
    }
}

contract OverdueExclusionTest is RegistryFeasibility {
    constructor() {
        genesisSize = 6;
    }

    function _overdueWithExclusion(uint64 excluded) private returns (uint64 id) {
        id = _schedule(VRC.K_FORCE_REMOVE, abi.encode(uint64(1)));
        vm.mockCall(
            address(evidence), abi.encodeCall(evidence.excluded, (excluded)), abi.encode(true)
        );
        _advance(vr.activeModule().stallDeadline + 1, 1200);
    }

    function test_overdueRemovalAlreadyExcludedBindsOnceWithEvidenceReason() public {
        uint64 id = _overdueWithExclusion(1);
        assertEq(gate().path, 3);
        assertEq(vr.health(), VRC.STALLED);
        assertEq(_vrElect(ORIGIN), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertEq(vr.change(id).state, VRC.CH_BOUND);
        assertEq(vr.change(id).boundTo, rid);
        (bool published, QualityResult memory r) = quality.qualityOutput(rid);
        assertTrue(published);
        assertEq(r.primary.length, 5);
        assertEq(r.departures.length, 6);
        assertEq(r.departures[0], 1);
        for (uint256 i = 1; i < r.departures.length; ++i) {
            assertEq(r.departures[i], 0);
        }
    }

    function test_distinctExclusionExceedsBudgetAndHoldPreservesRemovalAge() public {
        uint64 id = _overdueWithExclusion(2);
        uint64 start = vr.change(id).scheduledAt;
        Gate memory g = gate();
        assertEq(g.path, 2);
        assertEq(vr.health(), VRC.HEALTHY);
        QualityEvidence memory e = sample(g);
        for (uint256 i; i < e.n; ++i) {
            e.rows[i].evmTurns = e.rows[i].evmSuccesses = 0;
        }
        assertEq(consume(e), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.change(id).state, VRC.CH_SCHEDULED);
        assertEq(vr.change(id).scheduledAt, start);
        _advance(600, 1200);
        assertEq(gate().path, 2);
        assertEq(vr.health(), VRC.HEALTHY);
    }
}
