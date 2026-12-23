// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Vm} from "forge-std/Vm.sol";
import {PosBase} from "./PosBase.sol";
import {PosLimitBase} from "./PosLimit.t.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {VRCodec} from "../../../src/vr/VRCodec.sol";
import {ElectionStorage} from "../../../src/p85/ElectionPolicy.sol";
import {
    ElectionParams,
    Limits,
    RecordKind,
    OutputRejectedData,
    HolderRetirementData
} from "../../../src/p85/P85Types.sol";

/// @notice Historical PoPMissed records remain decodable and do not affect service eligibility.
contract PosPopMissTest is PosBase {
    function _electionParams() internal pure override returns (ElectionParams memory) {
        return ElectionParams(4, 16, 16, 4, 1, 1, 600, 1200);
    }

    function _missed(bytes32 rid, uint256 bitmap) internal {
        pushRecord(RecordKind.PoPMissed, abi.encode(rid, uint64(progress), bitmap));
    }

    // ---- the record in the other modules ----

    function test_vrIgnoresAPoPMissedRecordWithoutAnAnomaly() public {
        bytes32 r1 = keccak256("old result");
        _advance(10, 10);
        _missed(r1, 0x01);
        _missed(keccak256("foreign"), 0xffff);
        vm.recordLogs();
        _vrApplyAll();
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; ++i) {
            assertTrue(
                logs[i].topics[0] != keccak256("RecordAnomaly(uint64,uint8,uint8)"), "no anomaly"
            );
        }
        assertEq(custody.recordCursor(), roots.recordCount(), "custody passed over it");
        assertEq(vr.recordCursor(), roots.recordCount());
        assertEq(vr.health(), VRC.HEALTHY);
    }

    function test_custodyAppliesPoPMissedAsANoOp() public {
        bytes32 r1 = keccak256("old result");
        _advance(10, 10);
        _missed(r1, 0x03);
        custody.applyRootRecords(1);
        assertEq(custody.recordCursor(), roots.recordCount());
        assertEq(_state(r1), VRC.OUT_NONE);
    }

    function test_theCodecAcceptsOnlyAWellFormedPoPMissed() public pure {
        bytes32 r = keccak256("r");
        assertTrue(VRCodec.recordWellFormed(9, abi.encode(r, uint64(7), uint256(1))));
        assertTrue(VRCodec.recordWellFormed(9, abi.encode(r, type(uint64).max, uint256(0xffff))));
        assertFalse(VRCodec.recordWellFormed(9, abi.encode(bytes32(0), uint64(7), uint256(1))));
        assertFalse(VRCodec.recordWellFormed(9, abi.encode(r, uint64(7), uint256(0))));
        assertFalse(VRCodec.recordWellFormed(9, abi.encode(r, uint64(7), uint256(0x10000))));
        assertFalse(VRCodec.recordWellFormed(9, abi.encode(r, uint256(1) << 64, uint256(1))));
        assertFalse(VRCodec.recordWellFormed(9, abi.encode(r, uint64(7))));
        assertFalse(
            VRCodec.recordWellFormed(9, abi.encodePacked(abi.encode(r, uint64(7), uint256(1)), r))
        );
        assertFalse(VRCodec.recordWellFormed(10, abi.encode(r, uint64(7), uint256(1))));
    }
}
