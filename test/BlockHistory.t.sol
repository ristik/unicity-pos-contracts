// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.37;

import {SealRegistry} from "../src/SealRegistry.sol";
import {BlockHistory, ZeroParentHash, HistoryFull} from "../src/BlockHistory.sol";
import {AppendGap} from "../src/B1Layout.sol";
import {SealRegistryB1Helpers} from "./SealRegistryB1.t.sol";

/// @dev Runs the library on its own storage, for sizes the registry cannot reach block by block.
contract BlockHistoryHarness {
    function append(bytes32 leaf) external {
        BlockHistory.append(leaf);
    }

    function record(uint256 first, uint256 last) external {
        BlockHistory.record(first, last);
    }

    function root() external view returns (bytes32) {
        return BlockHistory.root(count());
    }

    function count() public view returns (uint256 c) {
        bytes32 slot = BlockHistory.F_COUNT;
        assembly ("memory-safe") {
            c := sload(slot)
        }
    }
}

/// @notice The block-hash history of the registry (bft-core docs/design/nb2-fresh-seals-block-history.md, section 3) against a
/// plain recursive tree over a list of leaves, which shares no code and no method with the contract's frontier.
contract BlockHistoryTest is SealRegistryB1Helpers {
    bytes32[] internal leaves;

    // ---------------------------------------------------------------- the independent tree

    /// @dev The node at height h and index i of the depth-32 tree over `leaves`, every absent leaf being zero.
    function nodeOf(uint256 h, uint256 i) internal view returns (bytes32) {
        if (h == 0) return i < leaves.length ? leaves[i] : bytes32(0);
        if (i << h >= leaves.length) return emptyNode(h);
        return keccak256(abi.encodePacked(nodeOf(h - 1, 2 * i), nodeOf(h - 1, 2 * i + 1)));
    }

    function emptyNode(uint256 h) internal pure returns (bytes32 z) {
        for (uint256 k = 0; k < h; k++) {
            z = keccak256(abi.encodePacked(z, z));
        }
    }

    function pathOf(uint256 i) internal view returns (bytes32[32] memory s) {
        for (uint256 h = 0; h < 32; h++) {
            s[h] = nodeOf(h, (i >> h) ^ 1);
        }
    }

    // ---------------------------------------------------------------- helpers

    function leaf(uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode("block hash", i));
    }

    function historyCount() internal view returns (uint256) {
        return uint256(vm.load(A_SR, fixedSlot("history.count")));
    }

    function branch(uint256 h) internal view returns (bytes32) {
        return vm.load(A_SR, branchSlotOf(h));
    }

    /// @dev One whole block over the parent hash leaf(number of blocks so far).
    function plainBlock() internal {
        OpenArgs memory a = plainAt(uint64(uintWord("clock.rootRound")) + 1);
        a.parentHash = leaf(leaves.length);
        leaves.push(a.parentHash);
        step(a);
    }

    function epochBlock(uint64 delta) internal {
        OpenArgs memory a = ackAt(uint64(uintWord("clock.rootRound")) + 10, delta, 3);
        a.parentHash = leaf(leaves.length);
        leaves.push(a.parentHash);
        step(a);
    }

    function inHistory(uint64 epoch, uint64 number, bytes32 blockHash, bytes32[32] memory s)
        internal
        view
        returns (bool)
    {
        return SealRegistry(A_SR).blockInHistory(epoch, number, blockHash, s);
    }

    // ---------------------------------------------------------------- the first blocks

    function test_genesisHoldsNoHistoryWord() public view {
        assertEq(historyCount(), 0);
        for (uint256 h = 0; h < 32; h++) {
            assertEq(branch(h), bytes32(0));
        }
        (bytes32 root, uint64 count) = SealRegistry(A_SR).historyOf(ROOT_EPOCH);
        assertEq(root, bytes32(0));
        assertEq(count, 0);
    }

    /// Blocks 1 to 3 with every history word: after block b the count is b and the leaves are the hashes of blocks 0 to b - 1.
    function test_theFirstThreeBlocksWordByWord() public {
        plainBlock();
        assertEq(historyCount(), 1);
        assertEq(branch(0), leaf(0));
        assertEq(branch(1), bytes32(0));

        plainBlock();
        assertEq(historyCount(), 2);
        assertEq(branch(0), leaf(0), "a word of an unset bit keeps its old value");
        assertEq(branch(1), keccak256(abi.encodePacked(leaf(0), leaf(1))));
        assertEq(branch(2), bytes32(0));

        plainBlock();
        assertEq(historyCount(), 3);
        assertEq(branch(0), leaf(2));
        assertEq(branch(1), keccak256(abi.encodePacked(leaf(0), leaf(1))));
        assertEq(branch(2), bytes32(0));
        for (uint256 e = 0; e < 4; e++) {
            assertEq(vm.load(A_SR, historyEpochSlot(e, 0)), bytes32(0));
            assertEq(vm.load(A_SR, historyEpochSlot(e, 1)), bytes32(0), "no epoch installed");
        }
    }

    /// The very first block installs an epoch: the record covers block 0 alone.
    function test_anEpochInstalledInTheFirstBlockCoversTheGenesisBlock() public {
        epochBlock(1);
        (bytes32 root, uint64 count) = SealRegistry(A_SR).historyOf(ROOT_EPOCH + 1);
        assertEq(count, 1);
        assertEq(root, nodeOf(32, 0));
        assertTrue(inHistory(ROOT_EPOCH + 1, 0, leaf(0), pathOf(0)));
        assertFalse(inHistory(ROOT_EPOCH + 1, 1, leaf(1), pathOf(1)));
    }

    // ---------------------------------------------------------------- epoch records

    function test_everyInstalledEpochStoresTheRootAndCountOfItsBlock() public {
        uint64 epoch = ROOT_EPOCH;
        for (uint256 k = 0; k < 6; k++) {
            for (uint256 i = 0; i < k; i++) {
                plainBlock();
            }
            epochBlock(1);
            epoch++;
            (bytes32 root, uint64 count) = SealRegistry(A_SR).historyOf(epoch);
            assertEq(count, leaves.length);
            assertEq(root, nodeOf(32, 0));
            for (uint256 i = 0; i < leaves.length; i++) {
                assertTrue(inHistory(epoch, uint64(i), leaves[i], pathOf(i)));
            }
        }
        // Later appends leave the older records alone.
        (, uint64 first) = SealRegistry(A_SR).historyOf(ROOT_EPOCH + 1);
        assertEq(first, 1);
    }

    function test_twoEpochsInstalledInOneBlockStoreTheSameRecord() public {
        plainBlock();
        plainBlock();
        epochBlock(2);
        assertEq(tipEpoch(), ROOT_EPOCH + 2);
        (bytes32 root2, uint64 count2) = SealRegistry(A_SR).historyOf(ROOT_EPOCH + 1);
        (bytes32 root3, uint64 count3) = SealRegistry(A_SR).historyOf(ROOT_EPOCH + 2);
        assertEq(count2, 3);
        assertEq(count3, 3);
        assertEq(root2, nodeOf(32, 0));
        assertEq(root3, root2);
        assertEq(vm.load(A_SR, historyEpochSlot(ROOT_EPOCH + 3, 1)), bytes32(0));
        assertEq(vm.load(A_SR, historyEpochSlot(ROOT_EPOCH, 1)), bytes32(0));
        // the last covered block is the installing block's parent
        assertTrue(inHistory(ROOT_EPOCH + 1, 2, leaf(2), pathOf(2)));
        assertTrue(inHistory(ROOT_EPOCH + 2, 2, leaf(2), pathOf(2)));
    }

    // ---------------------------------------------------------------- the view

    function _sevenBlocksThenAnEpoch() internal returns (uint64 epoch) {
        for (uint256 i = 0; i < 7; i++) {
            plainBlock();
        }
        epochBlock(1);
        plainBlock(); // a leaf the record doesn't cover
        leaves.pop();
        return ROOT_EPOCH + 1;
    }

    function test_firstAndLastCoveredBlock() public {
        uint64 epoch = _sevenBlocksThenAnEpoch();
        assertTrue(inHistory(epoch, 0, leaf(0), pathOf(0)), "genesis block");
        assertTrue(inHistory(epoch, 7, leaf(7), pathOf(7)), "parent of the installing block");
        assertFalse(inHistory(epoch, 8, leaf(8), pathOf(8)), "the installing block");
        // An empty leaf is at every index from the count on. It never passes.
        assertFalse(inHistory(epoch, 8, bytes32(0), pathOf(8)), "empty leaf");
        assertFalse(inHistory(epoch, type(uint64).max, bytes32(0), pathOf(8)));
        // Bits above the depth can't alias a covered block.
        assertFalse(inHistory(epoch, uint64(1 << 32), leaf(0), pathOf(0)));
    }

    function test_oneWrongPieceFails() public {
        uint64 epoch = _sevenBlocksThenAnEpoch();
        bytes32[32] memory s = pathOf(5);
        assertTrue(inHistory(epoch, 5, leaf(5), s));
        for (uint256 h = 0; h < 32; h++) {
            bytes32 good = s[h];
            s[h] = bytes32(uint256(good) ^ 1);
            assertFalse(inHistory(epoch, 5, leaf(5), s), "wrong sibling");
            s[h] = good;
        }
        assertFalse(inHistory(epoch, 4, leaf(5), s), "wrong number");
        assertFalse(inHistory(epoch, 5, leaf(4), s), "wrong hash");
        assertFalse(inHistory(ROOT_EPOCH, 5, leaf(5), s), "genesis epoch has no record");
        assertFalse(inHistory(epoch + 1, 5, leaf(5), s), "epoch not installed");
        assertFalse(inHistory(type(uint64).max, 5, leaf(5), s));
        assertFalse(
            inHistory(0, 0, bytes32(0), pathOf(0)), "an absent record never matches a zero root"
        );
    }

    /// The view answers every input the decoder accepts.
    function testFuzz_theViewNeverReverts(
        uint64 epoch,
        uint64 number,
        bytes32 blockHash,
        bytes32[32] calldata siblings,
        bool installed
    ) public {
        uint64 known = _sevenBlocksThenAnEpoch();
        (bool ok, bytes memory ret) = A_SR.staticcall{gas: 200_000}(
            abi.encodeCall(
                SealRegistry.blockInHistory,
                (installed ? known : epoch, number, blockHash, siblings)
            )
        );
        assertTrue(ok);
        assertEq(ret.length, 32);
        assertFalse(abi.decode(ret, (bool)));
        (ok, ret) = A_SR.staticcall(abi.encodeCall(SealRegistry.historyOf, (epoch)));
        assertTrue(ok);
        assertEq(ret.length, 64);
    }

    // ---------------------------------------------------------------- refusals

    function test_aZeroParentHashIsRefused() public {
        OpenArgs memory a = plainAt(5);
        premiseOpenSucceeds(a);
        a.parentHash = bytes32(0);
        refuse(a, ZeroParentHash.selector);
    }

    /// The append comes after the caller, initialization and phase checks and before every other one.
    function test_theAppendIsCheckedRightAfterThePhase() public {
        OpenArgs memory a = plainAt(5);
        a.parentHash = bytes32(0);
        assertRefused(address(this), openCalldata(a), SealRegistry.NotSystemCaller.selector);
        a.n = 0; // would be RoundNotAhead
        refuse(a, ZeroParentHash.selector);
        a.parentHash = PARENT_HASH;
        refuse(a, SealRegistry.RoundNotAhead.selector);
        a = plainAt(5);
        openAsSystem(a);
        a.parentHash = bytes32(0);
        refuse(a, SealRegistry.PreviousNotFinalized.selector);
    }

    function test_theFullHistoryIsRefusedAndTheLastLeafIsNot() public {
        OpenArgs memory a = plainAt(5);
        vm.store(A_SR, fixedSlot("history.count"), bytes32(uint256(2 ** 32 - 1)));
        refuse(a, HistoryFull.selector);
        vm.store(A_SR, fixedSlot("history.count"), bytes32(uint256(2 ** 32 - 2)));
        openAsSystem(a);
        assertEq(historyCount(), 2 ** 32 - 1);
    }

    /// A refusal after the append takes the append and the records with it.
    function test_aLaterRefusalRevertsTheAppend() public {
        plainBlock();
        OpenArgs memory a = ackAt(uint64(uintWord("clock.rootRound")) + 10, 2, 3);
        premiseOpenSucceeds(a);
        a.update.newEntries[1].epoch++;
        refuse(a, AppendGap.selector); // assertRefused compares every history word
        assertEq(historyCount(), 1);
    }

    // ---------------------------------------------------------------- sizes

    /// Every size up to 300, so 2^k and 2^k +- 1 up to 256, against the independent tree.
    function test_everySmallSizeHasTheIndependentRoot() public {
        BlockHistoryHarness tree = new BlockHistoryHarness();
        assertEq(tree.root(), nodeOf(32, 0), "empty");
        for (uint256 n = 1; n <= 300; n++) {
            leaves.push(leaf(n - 1));
            tree.append(leaf(n - 1));
            assertEq(tree.count(), n);
            assertEq(tree.root(), nodeOf(32, 0));
        }
    }

    /// @dev The node at height h over `n` equal leaves, the first of them at its left edge.
    function equalLeavesNode(uint256 h, uint256 n, bytes32 x) internal pure returns (bytes32) {
        if (n == 0) return emptyNode(h);
        if (h == 0) return x;
        uint256 half = 1 << (h - 1);
        if (n == 1 << h) {
            bytes32 full = equalLeavesNode(h - 1, half, x);
            return keccak256(abi.encodePacked(full, full));
        }
        uint256 l = n < half ? n : half;
        return
            keccak256(
                abi.encodePacked(equalLeavesNode(h - 1, l, x), equalLeavesNode(h - 1, n - l, x))
            );
    }

    /// @dev Puts the harness at `n` equal leaves. The words of the unset bits hold garbage, which must never be read.
    function _seed(BlockHistoryHarness tree, uint256 n, bytes32 x) internal {
        for (uint256 h = 0; h < 32; h++) {
            bytes32 w = (n >> h) & 1 == 1
                ? equalLeavesNode(h, 1 << h, x)
                : keccak256(abi.encode("stale", h));
            vm.store(address(tree), branchSlotOf(h), w);
        }
        vm.store(address(tree), fixedSlot("history.count"), bytes32(n));
    }

    /// 2^k - 1, 2^k and 2^k + 1 leaves for every k of the tree, up to the limit.
    function test_powersOfTwoUpToTheLimit() public {
        BlockHistoryHarness tree = new BlockHistoryHarness();
        bytes32 x = keccak256("equal leaf");
        for (uint256 k = 1; k <= 32; k++) {
            uint256 n = (1 << k) - 2;
            _seed(tree, n, x);
            assertEq(tree.root(), equalLeavesNode(32, n, x));
            for (uint256 j = 0; j < 3 && n < 2 ** 32 - 1; j++) {
                tree.append(x);
                assertEq(tree.count(), ++n);
                assertEq(tree.root(), equalLeavesNode(32, n, x));
            }
        }
        vm.expectRevert(HistoryFull.selector);
        tree.append(x);
    }

    function testFuzz_anySizeAppendsLikeTheIndependentTree(uint32 size) public {
        uint256 n = bound(size, 0, 2 ** 32 - 2);
        BlockHistoryHarness tree = new BlockHistoryHarness();
        bytes32 x = keccak256("equal leaf");
        _seed(tree, n, x);
        tree.append(x);
        assertEq(tree.root(), equalLeavesNode(32, n + 1, x));
    }
}
