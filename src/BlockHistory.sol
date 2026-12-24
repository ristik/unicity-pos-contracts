// SPDX-License-Identifier: UNLICENSED
// License not yet chosen: contract licensing is an explicit owner decision (bft-core #1), not a default.
pragma solidity 0.8.37;

/// The parent block hash given to open is zero.
error ZeroParentHash();
/// The history holds its limit of 2^32 - 1 leaves.
error HistoryFull();

/// @notice The chain's own block hashes in an append-only Merkle tree of depth 32, kept in the SealRegistry's storage.
/// Specification: bft-core docs/design/nb2-fresh-seals-block-history.md, section 3. Leaf i is the hash of EVM block i, a node is
/// keccak256(left || right) over 64 bytes and an empty leaf is 32 zero bytes. Only the frontier (one word per height), the leaf
/// count and one root and count per installed validator epoch are stored.
library BlockHistory {
    uint256 internal constant DEPTH = 32;
    uint256 internal constant MAX_LEAVES = 2 ** DEPTH - 1;

    bytes32 internal constant F_COUNT = keccak256("unicity.seal-registry/history.count");
    bytes32 internal constant F_BRANCH = keccak256("unicity.seal-registry/history.branch");
    bytes32 internal constant F_EPOCH = keccak256("unicity.seal-registry/history.epoch");

    /// keccak256(abi.encode(F("history.branch"), uint256(h))), h = 0..31.
    function branchSlot(uint256 h) internal pure returns (bytes32) {
        return _hash(F_BRANCH, bytes32(h));
    }

    /// keccak256(abi.encode(F("history.epoch"), uint256(e), uint256(f))): f = 0 the root, f = 1 the count.
    function epochSlot(uint256 e, uint256 f) internal pure returns (bytes32 slot) {
        bytes32 prefix = F_EPOCH;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, prefix)
            mstore(add(p, 0x20), e)
            mstore(add(p, 0x40), f)
            slot := keccak256(p, 0x60)
        }
    }

    /// Appends the next leaf: one frontier word and the count are written.
    function append(bytes32 leaf) internal {
        if (leaf == 0) revert ZeroParentHash();
        uint256 c = _load(F_COUNT);
        if (c >= MAX_LEAVES) revert HistoryFull();
        bytes32 node = leaf;
        uint256 h = 0;
        // c < 2^32 - 1 has a zero bit below height 32, so the loop ends inside the tree.
        while ((c >> h) & 1 == 1) {
            node = _hash(bytes32(_load(branchSlot(h))), node);
            ++h;
        }
        _store(branchSlot(h), uint256(node));
        _store(F_COUNT, c + 1);
    }

    /// Stores the current root and count under each epoch of [first, last].
    function record(uint256 first, uint256 last) internal {
        uint256 c = _load(F_COUNT);
        bytes32 r = root(c);
        for (uint256 e = first; e <= last; ++e) {
            _store(epochSlot(e, 0), uint256(r));
            _store(epochSlot(e, 1), c);
        }
    }

    /// The root over the first c leaves, c being the stored count.
    function root(uint256 c) internal view returns (bytes32 node) {
        bytes32 zero = 0;
        for (uint256 h = 0; h < DEPTH; ++h) {
            node =
                (c >> h) & 1 == 1 ? _hash(bytes32(_load(branchSlot(h))), node) : _hash(node, zero);
            zero = _hash(zero, zero);
        }
    }

    /// The root and count stored when epoch e was installed; a zero count means there is no record.
    function recordOf(uint256 e) internal view returns (bytes32 r, uint256 c) {
        r = bytes32(_load(epochSlot(e, 0)));
        c = _load(epochSlot(e, 1));
    }

    /// Whether leaf i of the tree with root r and count c is x. Siblings run from the leaf's height upwards.
    function contains(bytes32 r, uint256 c, uint256 i, bytes32 x, bytes32[32] calldata siblings)
        internal
        pure
        returns (bool)
    {
        if (i >= c) return false;
        bytes32 node = x;
        for (uint256 h = 0; h < DEPTH; ++h) {
            node = (i >> h) & 1 == 1 ? _hash(siblings[h], node) : _hash(node, siblings[h]);
        }
        return node == r;
    }

    function _hash(bytes32 left, bytes32 right) private pure returns (bytes32 node) {
        assembly ("memory-safe") {
            // The scratch space holds exactly the two words of a node.
            mstore(0x00, left)
            mstore(0x20, right)
            node := keccak256(0x00, 0x40)
        }
    }

    function _load(bytes32 slot) private view returns (uint256 value) {
        assembly ("memory-safe") {
            value := sload(slot)
        }
    }

    function _store(bytes32 slot, uint256 value) private {
        assembly ("memory-safe") {
            sstore(slot, value)
        }
    }
}
