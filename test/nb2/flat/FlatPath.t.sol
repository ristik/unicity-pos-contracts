// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {BlockHistory} from "../../../src/BlockHistory.sol";
import {FlatReceipts} from "../../../src/nb2/verifier/flat/FlatReceipts.sol";
import {
    FlatClaim,
    FlatVerdict,
    FlatWire as W,
    BadPredecessor,
    BadStep
} from "../../../src/nb2/verifier/flat/FlatTypes.sol";
import {PathHarness} from "./PathHarness.sol";

/// @notice Receipts by the chain's own block-hash history (bft-core docs/design/nb2-fresh-seals-block-history.md, section 4),
///         made from the signed corpus: the same receipts with a path in place of the certificate.
contract FlatPathTest is PathHarness {
    function setUp() public override {
        super.setUp();
        _installRegistry();
        _loadTrust(_path("root"));
    }

    // ---- the deposit ------------------------------------------------------------------------------------------------

    function _root() private view returns (bytes memory) {
        return vm.readFileBinary(string.concat(_path("root"), "evidence.bin"));
    }

    function testDepositByPathGivesTheSameVerdict() external {
        bytes memory evidence = _root();
        (bytes memory witness,) = _depositWitness(evidence);
        FlatVerdict memory byPath = ordinary.verifyReturn(gamma, _withAllocation(evidence, witness));
        assertEq(abi.encode(byPath), vm.readFileBinary(string.concat(_path("root"), "verdict.bin")));
        // The certificate route never asks the registry.
        vm.expectCall(REGISTRY, bytes(""), 0);
        FlatVerdict memory byCertificate = ordinary.verifyReturn(gamma, evidence);
        assertEq(abi.encode(byPath), abi.encode(byCertificate));
    }

    function _refused(bytes memory evidence) private {
        vm.expectRevert(BadStep.selector);
        ordinary.verifyReturn(gamma, evidence);
    }

    function testDepositPathFaults() external {
        bytes memory evidence = _root();
        (bytes memory witness, uint256 height) = _depositWitness(evidence);
        // Another length, with the right bytes as far as they go.
        uint256[5] memory lengths = [uint256(1), 1000, 1031, 1033, 1064];
        for (uint256 i; i < lengths.length; ++i) {
            bytes memory other = _bytes(bytes.concat(witness, new bytes(64)), 0, lengths[i]);
            _refused(_withAllocation(evidence, other));
        }
        // A flipped bit in the epoch and in the first, a middle and the last sibling.
        uint256[4] memory pos = [uint256(7), 8, 520, 1031];
        for (uint256 i; i < pos.length; ++i) {
            bytes memory other = bytes.concat(witness);
            other[pos[i]] ^= 0x01;
            _refused(_withAllocation(evidence, other));
        }
        // The record ends just before the block.
        vm.store(REGISTRY, BlockHistory.epochSlot(EPOCH, 1), bytes32(height));
        _refused(_withAllocation(evidence, witness));
        vm.store(REGISTRY, BlockHistory.epochSlot(EPOCH, 1), bytes32(height + 1));
        ordinary.verifyReturn(gamma, _withAllocation(evidence, witness));
        // A registry that doesn't answer, or not with exactly one word that is 1.
        bytes[3] memory codes = [bytes(hex""), hex"600260005260206000f3", hex"600160005260406000f3"];
        for (uint256 i; i < codes.length; ++i) {
            vm.etch(REGISTRY, codes[i]);
            _refused(_withAllocation(evidence, witness));
        }
    }

    // ---- receipts that travel by themselves -------------------------------------------------------------------------

    function _blob(bytes memory input, uint256 where) private pure returns (bytes memory) {
        return _bytes(input, where + 4, uint32(bytes4(_word(input, where))));
    }

    function _replace(bytes memory input, uint256 where, bytes memory proof)
        private
        pure
        returns (bytes memory)
    {
        uint256 old = uint32(bytes4(_word(input, where)));
        uint256 total = uint256(_word(input, 36));
        bytes memory body = bytes.concat(
            _bytes(input, 68, where - 68),
            bytes4(uint32(proof.length)),
            proof,
            _bytes(input, where + 4 + old, 64 + total - where - old)
        );
        return bytes.concat(
            _bytes(input, 0, 4),
            bytes32(uint256(32)),
            bytes32(body.length),
            body,
            new bytes((32 - body.length % 32) % 32)
        );
    }

    /// @dev Replays one accepted packet with its predecessor receipt by path, then with faults of the path.
    function _predecessorByPath(bytes memory input, uint256 where, bytes memory eventBytes)
        private
    {
        (bytes memory witness, bytes memory v2, uint256 height) = _forProof(_blob(input, where));
        bytes memory packet = _replace(input, where, v2);
        _event(packet, eventBytes);
        // The witness's length is exact.
        bytes memory tail = _bytes(v2, 5 + W.WITNESS, v2.length - 5 - W.WITNESS);
        bytes memory longer = bytes.concat(hex"8602590409", witness, hex"00", tail);
        _fails(_replace(input, where, longer), BadPredecessor.selector);
        // Version 3 doesn't exist.
        v2[1] = 0x03;
        _fails(_replace(input, where, v2), BadPredecessor.selector);
        v2[1] = 0x02;
        v2[5 + 8] ^= 0x01;
        _fails(_replace(input, where, v2), BadPredecessor.selector);
        vm.store(REGISTRY, BlockHistory.epochSlot(EPOCH, 1), bytes32(height));
        _fails(packet, BadPredecessor.selector);
    }

    function testGapPredecessorByPath() external {
        for (uint256 kind = 1; kind <= 2; ++kind) {
            string memory path =
                _path(string.concat("cold/advance-kind", vm.toString(kind), "-count1"));
            _predecessorByPath(
                vm.readFileBinary(string.concat(path, "calldata.bin")),
                68 + 43,
                vm.readFileBinary(string.concat(path, "event.bin"))
            );
        }
    }

    function testRunPredecessorByPath() external {
        _loadTrust(_path("shared-claim"));
        bytes memory trace = vm.readFileBinary(string.concat(_path("shared-claim"), "trace.bin"));
        uint256 cursor;
        for (uint256 i; i < 6; ++i) {
            (, cursor) = _field(trace, cursor);
        }
        bytes[6] memory call_;
        for (uint256 i; i < 6; ++i) {
            (call_[i], cursor) = _field(trace, cursor);
        }
        assertEq(uint8(call_[0][68 + 42]), 1);
        _predecessorByPath(call_[0], 68 + 43 + 290, bytes.concat(call_[3], call_[4]));
    }

    /// @dev The deposit entry takes version 1 only: the witness of a deposit travels beside the signed reason.
    function testDepositEntryRefusesVersionTwo() external {
        bytes memory evidence = _root();
        (uint256 pos, uint256 len) = this.depositProof(evidence);
        bytes memory v1 = _bytes(evidence, pos, len);
        (bytes memory witness, bytes memory v2,) = _forProof(v1);
        FlatReceipts.ReceiptEnv memory env = FlatReceipts.ReceiptEnv(3, 7, hex"80", address(0xf200));
        (FlatClaim memory claim,, bytes memory data) = receipts.deposit(env, v1, witness);
        assertEq(claim.packed.length, 0);
        bytes memory other;
        (claim,, other) = receipts.receipt(env, v2);
        assertEq(claim.packed.length, 0);
        assertEq(other, data);
        (claim,, other) = receipts.deposit(env, v1, "");
        assertGt(claim.packed.length, 0);
        assertEq(other, data);
        vm.expectRevert();
        receipts.deposit(env, v2, "");
        vm.expectRevert();
        receipts.deposit(env, v2, witness);
        vm.expectRevert(BadStep.selector);
        receipts.deposit(env, v1, bytes.concat(witness, hex"00"));
    }
}
