// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {BadStep, FlatClaim, FlatWire} from "./FlatTypes.sol";

interface IBlockHistory {
    function blockInHistory(
        uint64 epoch,
        uint64 number,
        bytes32 blockHash,
        bytes32[32] calldata siblings
    ) external view returns (bool);
}

library FlatNative {
    address internal constant CERT = address(0x0100);
    address internal constant MEMBER = address(0x0102);
    address internal constant REGISTRY = 0xff00000000000000000000000000000000000002;
    uint256 private constant MAX_BATCH_BYTES = 262144;
    uint256 private constant MAX_CLAIMS = 16;
    // Everything of a packed claim except its certificate: partition, shard, three hashes and two lengths.
    uint256 private constant CLAIM_HEAD = 139;

    struct Batch {
        bytes buffer;
        uint256 size;
        uint256 count;
        // A batch that fails on rollover is not an immediate refusal: T1 diagnoses operations and
        // unused pages first. The failure is kept and raised by the final flush.
        bool failed;
    }

    /// @param source bytes of the evidence that can hold certificates. Every claim copies one certificate of its own from there, so
    ///        the pending claims never need more than that and their heads. A small return pays for a small buffer.
    function batch(uint256 source) internal pure returns (Batch memory b) {
        uint256 capacity = 4 + MAX_CLAIMS * CLAIM_HEAD + source;
        b.buffer = new bytes(capacity < MAX_BATCH_BYTES ? capacity : MAX_BATCH_BYTES);
        b.size = 4;
    }

    function append(Batch memory b, FlatClaim memory claim) internal view {
        // With 16 claims the per-certificate bounds also imply <=256 signatures,
        // <=4608 path elements and <32768 CBOR tokens.
        if (b.failed) return;
        if (b.count == MAX_CLAIMS || b.size + claim.packed.length > b.buffer.length) {
            if (!verify(b)) {
                b.failed = true;
                return;
            }
        }
        bytes memory raw = claim.packed;
        uint256 offset = b.size;
        assembly ("memory-safe") {
            mcopy(add(add(mload(b), 32), offset), add(raw, 32), mload(raw))
        }
        b.size += raw.length;
        ++b.count;
    }

    /// @dev Raise any deferred rollover failure, then verify the pending claims.
    function flush(Batch memory b) internal view {
        if (b.failed || !verify(b)) revert BadStep();
    }

    function verify(Batch memory b) private view returns (bool) {
        uint256 count = b.count;
        if (count == 0) return true;
        bytes memory input = b.buffer;
        uint256 size = b.size;
        assembly ("memory-safe") {
            let p := add(input, 32)
            // Version 2, flags 1: only seals of the current and the previous epoch count.
            // This write must preserve the first claim, which starts at byte four.
            mstore(p, or(and(mload(p), sub(shl(224, 1), 1)), shl(224, or(0x02010000, count))))
        }
        if (!check(CERT, 2, input, size)) return false;
        b.size = 4;
        b.count = 0;
        return true;
    }

    function singleton(FlatClaim memory claim) internal view returns (bool) {
        bytes memory input = bytes.concat(hex"02010001", claim.packed);
        return check(CERT, 2, input, input.length);
    }

    /// @dev Whether the SealRegistry's record of the witness's epoch holds `blockHash` as the hash of block `height`.
    function inHistory(bytes calldata witness, uint256 height, bytes32 blockHash)
        internal
        view
        returns (bool ok)
    {
        if (witness.length != FlatWire.WITNESS) return false;
        bytes4 selector = IBlockHistory.blockInHistory.selector;
        address registry = REGISTRY;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, selector)
            mstore(add(p, 4), shr(192, calldataload(witness.offset)))
            mstore(add(p, 36), height)
            mstore(add(p, 68), blockHash)
            calldatacopy(add(p, 100), add(witness.offset, 8), 1024)
            ok := staticcall(gas(), registry, p, 1124, 0, 32)
            ok := and(ok, and(eq(returndatasize(), 32), eq(mload(0), 1)))
        }
    }

    function member(bytes32 root, bytes32 sid, bytes32 leaf, bytes calldata path)
        internal
        view
        returns (bool)
    {
        bytes memory input = abi.encodePacked(hex"01000001", root, sid, uint32(32), leaf, path);
        return check(MEMBER, 1, input, input.length);
    }

    function check(address target, uint256 version, bytes memory input, uint256 size)
        private
        view
        returns (bool ok)
    {
        assembly ("memory-safe") {
            ok := staticcall(gas(), target, add(input, 32), size, 0, 64)
            ok := and(
                ok,
                and(eq(returndatasize(), 64), and(eq(mload(0), version), eq(mload(32), 1)))
            )
        }
    }
}
