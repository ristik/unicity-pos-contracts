// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Vm} from "forge-std/Test.sol";
import {VRBase} from "./VRBase.sol";
import {MockModule, MockHolder} from "./VRMocks.sol";
import {VRShared} from "../../src/vr/VRShared.sol";
import {VRChanges} from "../../src/vr/VRChanges.sol";
import {VRC} from "../../src/vr/VRConstants.sol";
import {ChangeView, Member} from "../../src/vr/VRTypes.sol";

/// @notice What an exact return does to the changes bound to the returned result. The committee stays K, so a ForceRemove has had no
/// effect and goes back to Scheduled. Every other accepted change took effect with the committed result and stays Active.
contract VRReturnedRemovalTest is VRBase {
    bytes32 private constant RELEASED = keccak256("ChangeReleased(uint64,bytes32,uint8,uint8)");

    function setUp() public {
        _setUpVR(5, 1, 5, 16);
    }

    /// @dev A published output without member 5, with `removal` bound to it.
    function _bound(uint64 removal, string memory name) private returns (bytes32 rid) {
        if (vr.committee().length == 5) module.setMembers(_without(_members(), 5));
        rid = _rid(name);
        assertEq(_moduleReserve(rid, true), VRC.ELECT_RESERVED);
        ChangeView memory c = vr.change(removal);
        assertEq(c.state, VRC.CH_BOUND);
        assertEq(c.boundTo, rid);
    }

    function _return(bytes32 rid, uint16 bitmap) private {
        _recRecoveryAck(rid);
        _recBoundary(rid, _nextEpoch(), true, bitmap);
        _applyAll();
        assertEq(_state(rid), VRC.OUT_RECOVERED);
        assertEq(vr.committee().length, 5);
        _advance(VRC.MIN_EPOCH_GAP, 1);
    }

    function _releases(uint64 id) private view returns (uint256 n) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == RELEASED && uint256(logs[i].topics[1]) == id) ++n;
        }
    }

    function _pending(uint64 id) private view returns (uint256 n) {
        uint64[] memory ids = vr.pendingChanges();
        for (uint256 i; i < ids.length; ++i) {
            if (ids[i] == id) ++n;
        }
    }

    function test_returnedRemovalKeepsItsDatesAndIsExecutedOnce() public {
        uint64 id = _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        ChangeView memory scheduled = vr.change(id);
        _advance(300, 600);
        bytes32 first = _bound(id, "first");
        vm.recordLogs();
        _return(first, 0);
        assertEq(_releases(id), 1);
        // state, reason, delays, scheduledAt, epoch, binding and payload are those before the first election
        assertEq(abi.encode(vr.change(id)), abi.encode(scheduled));
        assertEq(_pending(id), 1);
        (uint64[] memory changes, uint64[] memory members) = _scheduledRemovals();
        assertEq(changes.length, 1);
        assertEq(changes[0], id);
        assertEq(members[0], 5);

        bytes32 second = _bound(id, "second");
        vm.recordLogs();
        _acknowledge(second, 0);
        assertEq(_releases(id), 1);
        assertEq(vr.committee().length, 4);
        ChangeView memory done = vr.change(id);
        assertEq(done.state, VRC.CH_ACTIVE);
        assertEq(done.activeRootEpoch, vr.config().knownRootEpoch);
        assertEq(_pending(id), 0);

        // later results neither bind nor release it again
        module.clearMembers();
        _advance(VRC.MIN_EPOCH_GAP, 1);
        vm.recordLogs();
        bytes32 third = _rid("third");
        assertEq(_moduleReserve(third, true), VRC.ELECT_RESERVED);
        assertEq(vr.output(third).changes.length, 0);
        _acknowledge(third, 0);
        assertEq(_releases(id), 0);
        assertEq(abi.encode(vr.change(id)), abi.encode(done));
    }

    function _scheduledRemovals() private view returns (uint64[] memory ids, uint64[] memory who) {
        uint64[] memory all = vr.pendingChanges();
        ids = new uint64[](all.length);
        who = new uint64[](all.length);
        uint256 n;
        for (uint256 i; i < all.length; ++i) {
            ChangeView memory c = vr.change(all[i]);
            if (c.kind != VRC.K_FORCE_REMOVE || c.state != VRC.CH_SCHEDULED) continue;
            ids[n] = all[i];
            who[n++] = abi.decode(c.payload, (uint64));
        }
        assembly ("memory-safe") {
            mstore(ids, n)
            mstore(who, n)
        }
    }

    function test_repeatedReturnsNeitherMultiplyNorLoseTheRemoval() public {
        uint64 id = _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        bytes memory scheduled = abi.encode(vr.change(id));
        for (uint256 i; i < 4; ++i) {
            _return(_bound(id, string(abi.encodePacked("returned", bytes1(uint8(48 + i))))), 0);
            assertEq(abi.encode(vr.change(id)), scheduled);
            assertEq(_pending(id), 1);
        }
        // it occupies exactly one of the four places for pending removals
        for (uint64 i = 1; i <= 3; ++i) {
            _queue(VRC.K_FORCE_REMOVE, abi.encode(i));
        }
        vm.expectRevert(
            abi.encodeWithSelector(VRShared.QueueRefused.selector, VRChanges.TOO_MANY_FORCE_REMOVES)
        );
        vr.queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(4)));

        _acknowledge(_bound(id, "last"), 0);
        assertEq(_changeState(id), VRC.CH_ACTIVE);
        assertEq(_pending(id), 0);
        assertEq(vr.committee().length, 4);
        // and frees that place once
        _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(4)));
        assertEq(vr.pendingChanges().length, 4);
    }

    function test_cancelledRemovalStaysCancelledAfterAReturn() public {
        uint64 cancelled = _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        vr.cancel(cancelled);
        uint64 id = _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        bytes32 first = _bound(id, "first");
        assertEq(vr.output(first).changes.length, 1);
        vm.expectRevert(VRShared.NotCancellable.selector);
        vr.cancel(id);
        _return(first, 0);
        assertEq(_changeState(cancelled), VRC.CH_CANCELLED);

        // a returned removal can be cancelled like any scheduled one, and then no election takes it up
        vr.cancel(id);
        assertEq(vr.pendingChanges().length, 0);
        bytes32 second = _rid("second");
        assertEq(_moduleReserve(second, true), VRC.ELECT_RESERVED);
        assertEq(vr.output(second).changes.length, 0);
        _return(second, 0);
        assertEq(_changeState(id), VRC.CH_CANCELLED);
        assertEq(_changeState(cancelled), VRC.CH_CANCELLED);
        assertEq(vr.pendingChanges().length, 0);
    }

    function test_closedResultAndReturnReleaseTheRemovalAlike() public {
        uint64 id = _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        bytes memory scheduled = abi.encode(vr.change(id));
        _recClosed(_bound(id, "closed"));
        _applyAll();
        assertEq(abi.encode(vr.change(id)), scheduled);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _return(_bound(id, "returned"), 0);
        assertEq(abi.encode(vr.change(id)), scheduled);
    }

    function _refusedAsPending(uint64 member) private {
        vm.expectRevert(
            abi.encodeWithSelector(VRShared.QueueRefused.selector, VRChanges.REMOVAL_PENDING)
        );
        vr.queue(VRC.K_FORCE_REMOVE, abi.encode(member));
    }

    /// @dev The root refuses a result that lists two removals of one member, so the registry never holds two of them.
    function test_oneRemovalPerMemberCanBePending() public {
        Member[] memory all = _members();
        uint64 id = _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        _refusedAsPending(5);
        _passDelays();
        _refusedAsPending(5);
        vr.execute(id);
        _refusedAsPending(5);
        // another member is unaffected
        vr.cancel(_queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(4))));

        bytes32 rid = _bound(id, "returned");
        assertEq(vr.output(rid).changes.length, 1);
        _refusedAsPending(5);
        _return(rid, 0);
        _refusedAsPending(5);

        _acknowledge(_bound(id, "ordinary"), 0);
        assertEq(_changeState(id), VRC.CH_ACTIVE);
        vm.expectRevert(
            abi.encodeWithSelector(VRShared.QueueRefused.selector, VRChanges.NOT_IN_COMMITTEE)
        );
        vr.queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));

        // the member can be removed again once it is back in the committee
        module.setMembers(all);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        bytes32 back = _rid("back");
        assertEq(_moduleReserve(back, true), VRC.ELECT_RESERVED);
        _acknowledge(back, 0);
        assertEq(vr.committee().length, 5);
        _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        _refusedAsPending(5);
    }

    function test_cancelledRemovalAllowsAnother() public {
        vr.cancel(_queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(5))));
        uint64 id = _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        _refusedAsPending(5);
        vr.cancel(id);
        _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
    }

    function test_nativeRemovalReturnsAndIsRepeated() public {
        module.setMode(1, 1);
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        uint64 id = _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        bytes memory scheduled = abi.encode(vr.change(id));
        assertEq(_elect(), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertTrue(vr.output(rid).native);
        assertEq(_changeState(id), VRC.CH_BOUND);
        _return(rid, 0);
        assertEq(abi.encode(vr.change(id)), scheduled);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        bytes32 again = vr.openOutput();
        assertTrue(again != rid);
        _acknowledge(again, 0);
        assertEq(_changeState(id), VRC.CH_ACTIVE);
        assertEq(vr.committee().length, 4);
    }

    /// @dev One change of every kind that can be bound, and one more that the root rejects.
    function test_everyOtherKindTakesEffectAtAReturn() public {
        MockModule next = new MockModule(keccak256("next"));
        next.setVR(VR_ADDR);
        MockHolder gov = new MockHolder();
        uint64[] memory ids = new uint64[](10);
        ids[0] = _queue(
            VRC.K_SET_MODULE, abi.encode(address(next), address(next).codehash, bytes("init"))
        );
        ids[1] = _queue(VRC.K_SET_GOVERNOR, abi.encode(address(gov), address(gov).codehash));
        ids[2] = _queue(VRC.K_COMMITTEE_LIMITS, _limitsPayload(1, 4, 9));
        ids[3] = _queue(VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE)));
        ids[4] = _queue(
            VRC.K_REPLACE_AGGREGATOR,
            abi.encode(uint32(7), hex"80", keccak256("old"), new bytes(64), new bytes(64))
        );
        // the head of a configuration record: tag 39008, version 1, network 3, partition 9
        ids[5] = _queue(VRC.K_ADD_PARTITION, abi.encode(hex"d9986083010309", new bytes(64)));
        ids[6] = _queue(
            VRC.K_UPDATE_PARTITION, abi.encode(uint32(8), hex"80", keccak256("old"), new bytes(64))
        );
        ids[7] = _queue(
            VRC.K_SCHEDULE_ACTIVATION,
            abi.encode(
                keccak256("rule"),
                keccak256("release"),
                vr.config().knownRootEpoch + 3,
                ucTime + 3600,
                "rule"
            )
        );
        ids[8] = _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        ids[9] = _queue(
            VRC.K_UPDATE_PARTITION, abi.encode(uint32(10), hex"80", keccak256("old"), new bytes(64))
        );
        _passDelays();
        for (uint256 i; i < ids.length; ++i) {
            vr.execute(ids[i]);
        }
        bytes32 rid = _bound(ids[8], "all");
        assertEq(vr.output(rid).changes.length, ids.length);
        _return(rid, 1 << 9);

        for (uint256 i; i < 8; ++i) {
            assertEq(_changeState(ids[i]), VRC.CH_ACTIVE);
            assertEq(vr.change(ids[i]).activeRootEpoch, vr.config().knownRootEpoch);
        }
        assertEq(_changeState(ids[8]), VRC.CH_SCHEDULED);
        assertEq(_changeState(ids[9]), VRC.CH_REJECTED);
        assertEq(vr.pendingChanges().length, 1);
        assertEq(vr.activeModule().module, address(next));
        assertEq(next.attachMembers(), 5);
        assertEq(vr.config().governor, address(gov));
        assertEq(vr.config().nMax, 9);
        assertEq(vr.config().feesCurrent.feeCollector, address(0xFEE));
        assertEq(vr.activationCount(), 1);
        assertEq(vr.activationAt(0).changeId, ids[7]);
        assertEq(vr.health(), VRC.HEALTHY);
    }

    function test_ordinaryBoundaryActivatesTheRemoval() public {
        uint64 id = _queueScheduled(VRC.K_FORCE_REMOVE, abi.encode(uint64(5)));
        bytes32 rid = _bound(id, "ordinary");
        _acknowledge(rid, 0);
        assertEq(_changeState(id), VRC.CH_ACTIVE);
        assertEq(vr.change(id).boundTo, rid);
        assertEq(vr.pendingChanges().length, 0);
        assertEq(vr.committee().length, 4);
    }
}
