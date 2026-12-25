// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {BlockHistory} from "../../../src/BlockHistory.sol";
import {SealRegistry} from "../../../src/SealRegistry.sol";
import {Nb2Cbor as C} from "../../../src/nb2/verifier/Nb2Cbor.sol";
import {Nb2Evm} from "../../../src/nb2/verifier/Nb2Evm.sol";
import {FlatWire as W} from "../../../src/nb2/verifier/flat/FlatTypes.sol";
import {FlatHarness} from "./FlatHarness.sol";

/// @notice Turns receipts of the signed corpus into receipts by block-hash path. The registry is the real one, with a record written
///         for the block in question.
abstract contract PathHarness is FlatHarness {
    uint64 internal constant EPOCH = 9;

    function _installRegistry() internal {
        vm.etch(REGISTRY, type(SealRegistry).runtimeCode);
    }

    // ---- positions inside the corpus --------------------------------------------------------------------------------

    /// @return pos position of the deposit's receipt container in the evidence, and its length
    function depositProof(bytes calldata evidence)
        external
        pure
        returns (uint256 pos, uint256 len)
    {
        uint256 base = W.offset(evidence);
        // prelude, empty allocation, mint length
        uint256 p = C.version(C.array(C.tagged(base + 22, 39041), 8), 2);
        for (uint256 i; i < 4; ++i) {
            p = C.skip(p);
        }
        (uint256 reason, uint256 size,) = C.bstr(p);
        p = C.version(C.array(C.tagged(reason, 39051), 5), 1);
        for (uint256 i; i < 3; ++i) {
            p = C.skip(p);
        }
        return (p - base, reason + size - p);
    }

    /// @return tail everything of a version 1 container after the certificate, and the header's height and hash
    function container(bytes calldata proof)
        external
        pure
        returns (bytes memory tail, uint256 height, bytes32 hash)
    {
        uint256 base = W.offset(proof);
        (,, uint256 p) = C.bstr(C.version(C.array(base, 6), 1));
        tail = proof[p - base:];
        (uint256 hp, uint256 hl,) = C.bstr(p);
        (bool ok, Nb2Evm.Header memory h) = Nb2Evm.readHeader(hp, hl);
        assertTrue(ok);
        return (tail, h.number, h.hash);
    }

    /// @return shared the evidence of a deposit, mint and return with the mint's certificate replaced by the return's, as in a
    ///         batch of proofs asked for at once. The mint's path keeps its form, which the membership double doesn't check.
    function oneCertificate(bytes calldata evidence) external pure returns (bytes memory shared) {
        (, uint256 p) = W.stepBlob(evidence, 14, W.WITNESS);
        uint256 q;
        (, q) = W.stepBlob(evidence, p, W.MAX_RECEIPT);
        (bytes calldata mint, uint256 r) = W.stepBlob(evidence, q, W.MAX_MINT_PROOF);
        (bytes calldata pair, uint256 end) = W.stepBlob(evidence, r + 8, W.MAX_PAIR);
        assertEq(end, evidence.length);
        uint256 last = _certificateAt(pair, C.skip(W.offset(pair) + 1) - W.offset(pair));
        bytes memory proof = bytes.concat(mint[:_certificateAt(mint, 0)], pair[last:]);
        return bytes.concat(evidence[:q], bytes4(uint32(proof.length)), proof, evidence[r:]);
    }

    /// @dev Where the certificate starts in an inclusion proof: after the certification data, the time and the path.
    function _certificateAt(bytes calldata item, uint256 pos) private pure returns (uint256) {
        assertEq(bytes5(item[pos:pos + 5]), bytes5(0xd998798501));
        return C.skip(C.skip(C.skip(W.offset(item) + pos + 5))) - W.offset(item);
    }

    function _bytes(bytes memory b, uint256 pos, uint256 len)
        internal
        pure
        returns (bytes memory out)
    {
        out = new bytes(len);
        assembly ("memory-safe") { mcopy(add(out, 32), add(add(b, 32), pos), len) }
    }

    // ---- a record that holds the block ------------------------------------------------------------------------------

    function _record(uint256 height, bytes32 hash, uint256 count)
        internal
        returns (bytes memory witness)
    {
        witness = abi.encodePacked(EPOCH);
        bytes32 node = hash;
        for (uint256 h; h < 32; ++h) {
            bytes32 sibling = keccak256(abi.encode("sibling", h));
            witness = bytes.concat(witness, sibling);
            node = (height >> h) & 1 == 1
                ? keccak256(abi.encode(sibling, node))
                : keccak256(abi.encode(node, sibling));
        }
        vm.store(REGISTRY, BlockHistory.epochSlot(EPOCH, 0), node);
        vm.store(REGISTRY, BlockHistory.epochSlot(EPOCH, 1), bytes32(count));
        assertEq(witness.length, W.WITNESS);
    }

    function _forProof(bytes memory proof)
        internal
        returns (bytes memory witness, bytes memory v2, uint256 height)
    {
        bytes memory tail;
        bytes32 hash;
        (tail, height, hash) = this.container(proof);
        witness = _record(height, hash, height + 1);
        v2 = bytes.concat(hex"8602590408", witness, tail);
    }

    function _withAllocation(bytes memory evidence, bytes memory allocation)
        internal
        pure
        returns (bytes memory)
    {
        return bytes.concat(
            _bytes(evidence, 0, 14),
            bytes4(uint32(allocation.length)),
            allocation,
            _bytes(evidence, 18, evidence.length - 18)
        );
    }

    function _depositWitness(bytes memory evidence)
        internal
        returns (bytes memory witness, uint256 height)
    {
        (uint256 pos, uint256 len) = this.depositProof(evidence);
        (witness,, height) = _forProof(_bytes(evidence, pos, len));
    }
}
