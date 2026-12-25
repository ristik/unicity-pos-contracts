// SPDX-License-Identifier: UNLICENSED
pragma solidity 0.8.37;

import {SealRegistry} from "../src/SealRegistry.sol";
import {ZeroParentHash, HistoryFull} from "../src/BlockHistory.sol";
import {BlockHistoryHarness} from "./BlockHistory.t.sol";
import {SealRegistryB1Helpers} from "./SealRegistryB1.t.sol";

/// @notice The registry against the shared vectors in test/vectors/nb2-fresh-history-v1, copied from bft-core
/// testvectors/nb2-fresh-history-v1 (tree.json and open.json; the fresh flag's vectors are for the execution client).
contract BlockHistoryVectorsTest is SealRegistryB1Helpers {
    string internal constant TREE = "test/vectors/nb2-fresh-history-v1/tree.json";
    string internal constant OPEN = "test/vectors/nb2-fresh-history-v1/open.json";
    /// Epochs whose record words are compared, more than any vector installs.
    uint256 internal constant EPOCHS = 8;

    // Each read has its own call frame, so the file's memory goes with it.

    function readBytes(string calldata file, string calldata path)
        external
        view
        returns (bytes memory)
    {
        return vm.parseJsonBytes(vm.readFile(file), path);
    }

    // A path with [*] selects one field of every row. Its result is an encoded array, or the bare value if there is one row.

    function readWords(string calldata file, string calldata path)
        external
        view
        returns (bytes32[] memory words)
    {
        if (!vm.contains(path, "[*]")) {
            return vm.parseJsonBytes32Array(vm.readFile(file), path);
        }
        string[] memory rows = strings(vm.parseJson(vm.readFile(file), path));
        words = new bytes32[](rows.length);
        for (uint256 i = 0; i < rows.length; i++) {
            words[i] = vm.parseBytes32(string.concat("0x", rows[i]));
        }
    }

    function readUints(string calldata file, string calldata path)
        external
        view
        returns (uint256[] memory rows)
    {
        if (!vm.contains(path, "[*]")) return vm.parseJsonUintArray(vm.readFile(file), path);
        bytes memory raw = vm.parseJson(vm.readFile(file), path);
        if (raw.length != 32) return abi.decode(raw, (uint256[]));
        rows = new uint256[](1);
        rows[0] = abi.decode(raw, (uint256));
    }

    function readStrings(string calldata file, string calldata path)
        external
        view
        returns (string[] memory)
    {
        return strings(vm.parseJson(vm.readFile(file), path));
    }

    /// @dev One word in hex digits takes 128 bytes; an array of two or more takes more than twice that.
    function strings(bytes memory raw) internal pure returns (string[] memory rows) {
        if (raw.length != 128) return abi.decode(raw, (string[]));
        rows = new string[](1);
        rows[0] = abi.decode(raw, (string));
    }

    function has(string calldata file, string calldata path) external view returns (bool) {
        return vm.keyExistsJson(vm.readFile(file), path);
    }

    function row(string memory list, uint256 i, string memory field)
        internal
        pure
        returns (string memory)
    {
        return string.concat(".", list, "[", vm.toString(i), "]", field);
    }

    function isEmpty(string memory file, string memory list) internal view returns (bool) {
        return !this.has(file, string.concat(list, "[0]"));
    }

    /// @dev `account` holds exactly the listed history words: every other count, frontier or record word is zero.
    function assertHistory(
        address account,
        string memory file,
        string memory list,
        string memory where
    ) internal view {
        bytes32[] memory slots;
        bytes32[] memory values;
        if (!isEmpty(file, list)) {
            slots = this.readWords(file, string.concat(list, "[*].slot"));
            values = this.readWords(file, string.concat(list, "[*].value"));
        }
        for (uint256 i = 0; i < slots.length; i++) {
            assertEq(vm.load(account, slots[i]), values[i], where);
        }
        uint256 nonzero = vm.load(account, fixedSlot("history.count")) == 0 ? 0 : 1;
        for (uint256 h = 0; h < 32; h++) {
            if (vm.load(account, branchSlotOf(h)) != 0) nonzero++;
        }
        for (uint256 e = 0; e < EPOCHS; e++) {
            if (vm.load(account, historyEpochSlot(e, 0)) != 0) nonzero++;
            if (vm.load(account, historyEpochSlot(e, 1)) != 0) nonzero++;
        }
        assertEq(nonzero, slots.length, string.concat(where, ": unlisted words"));
    }

    function store(address account, string memory file, string memory list) internal {
        if (isEmpty(file, list)) return;
        bytes32[] memory slots = this.readWords(file, string.concat(list, "[*].slot"));
        bytes32[] memory values = this.readWords(file, string.concat(list, "[*].value"));
        for (uint256 i = 0; i < slots.length; i++) {
            vm.store(account, slots[i], values[i]);
        }
    }

    function word32(string memory file, string memory path) internal view returns (bytes32) {
        return bytes32(this.readBytes(file, path));
    }

    function leafOf(bytes32 domain, uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(domain, i));
    }

    // ---------------------------------------------------------------- tree.json

    function test_theStorageKeys() public view {
        assertEq(fixedSlot("history.count"), word32(TREE, ".slots.count"));
        bytes32[] memory branches = this.readWords(TREE, ".slots.branch");
        assertEq(branches.length, 32);
        for (uint256 h = 0; h < 32; h++) {
            assertEq(branchSlotOf(h), branches[h]);
        }
        uint256[] memory epochs = this.readUints(TREE, ".slots.epoch[*].epoch");
        bytes32[] memory roots = this.readWords(TREE, ".slots.epoch[*].root");
        bytes32[] memory counts = this.readWords(TREE, ".slots.epoch[*].count");
        for (uint256 i = 0; i < epochs.length; i++) {
            assertEq(historyEpochSlot(epochs[i], 0), roots[i]);
            assertEq(historyEpochSlot(epochs[i], 1), counts[i]);
        }
    }

    function test_theChains() public {
        uint256 chains = this.readStrings(TREE, ".chains[*].id").length;
        assertEq(chains, 3);
        for (uint256 c = 0; c < chains; c++) {
            BlockHistoryHarness tree = new BlockHistoryHarness();
            string memory opens = row("chains", c, ".opens");
            bytes32[] memory parents = this.readWords(TREE, string.concat(opens, "[*].parentHash"));
            uint256[] memory counts = this.readUints(TREE, string.concat(opens, "[*].count"));
            bytes32[] memory roots = this.readWords(TREE, string.concat(opens, "[*].root"));
            for (uint256 b = 0; b < parents.length; b++) {
                string memory open_ = string.concat(opens, "[", vm.toString(b), "]");
                tree.append(parents[b]);
                if (!isEmpty(TREE, string.concat(open_, ".installs"))) {
                    uint256[] memory epochs =
                        this.readUints(TREE, string.concat(open_, ".installs"));
                    tree.record(epochs[0], epochs[epochs.length - 1]);
                }
                assertEq(tree.count(), counts[b], open_);
                assertEq(tree.root(), roots[b], open_);
                assertHistory(address(tree), TREE, string.concat(open_, ".words"), open_);
            }
        }
    }

    function test_theSizes() public {
        BlockHistoryHarness tree = new BlockHistoryHarness();
        bytes32 domain = word32(TREE, ".leafDomain");
        uint256[] memory counts = this.readUints(TREE, ".sizes[*].count");
        bytes32[] memory roots = this.readWords(TREE, ".sizes[*].root");
        uint256 n;
        for (uint256 i = 0; i < counts.length; i++) {
            while (n < counts[i]) {
                tree.append(leafOf(domain, n++));
            }
            assertEq(tree.root(), roots[i]);
            string memory where = row("sizes", i, ".words");
            assertHistory(address(tree), TREE, where, where);
        }
        assertEq(n, 4097);
    }

    /// The appends and refusals through `open` on the given state; the live root through the library.
    function test_theAppendsAndRefusals() public {
        vm.pauseGasMetering(); // reading the file for every row takes most of a test's gas
        BlockHistoryHarness tree = new BlockHistoryHarness();
        string[] memory ids = this.readStrings(TREE, ".appends[*].id");
        uint256[] memory phases = this.readUints(TREE, ".appends[*].phase");
        assertEq(ids.length, 14);
        uint256 clean = vm.snapshotState();
        for (uint256 i = 0; i < ids.length; i++) {
            store(A_SR, TREE, row("appends", i, ".pre"));
            vm.store(A_SR, fixedSlot("phase"), bytes32(phases[i]));
            OpenArgs memory a = plainAt(5);
            if (this.has(TREE, row("appends", i, ".staleRound"))) a.n = 0;
            a.parentHash = word32(TREE, row("appends", i, ".parentHash"));
            if (this.has(TREE, row("appends", i, ".revert"))) {
                refuse(a, refusal(i));
            } else {
                openAsSystem(a);
                store(address(tree), TREE, row("appends", i, ".post"));
                assertEq(tree.root(), word32(TREE, row("appends", i, ".root")), ids[i]);
            }
            assertHistory(A_SR, TREE, row("appends", i, ".post"), ids[i]);
            vm.revertToState(clean);
        }
    }

    /// @dev The vectors name the two errors that belong to the registry contract and not to the history.
    function refusal(uint256 i) internal view returns (bytes4 selector) {
        string memory name = vm.parseJsonString(vm.readFile(TREE), row("appends", i, ".revert"));
        if (keccak256(bytes(name)) == keccak256("phase")) {
            return SealRegistry.PreviousNotFinalized.selector;
        }
        if (keccak256(bytes(name)) == keccak256("round")) {
            return SealRegistry.RoundNotAhead.selector;
        }
        selector = bytes4(this.readBytes(TREE, row("appends", i, ".selector")));
        assertTrue(selector == ZeroParentHash.selector || selector == HistoryFull.selector);
        assertEq(selector, bytes4(keccak256(bytes(name))));
    }

    function test_theProofsAndViews() public {
        vm.pauseGasMetering(); // reading the file for every row takes most of a test's gas
        assertEq(checkCalls("proofs"), 55);
        assertEq(checkCalls("views"), 5);
    }

    function checkCalls(string memory list) internal returns (uint256 n) {
        string[] memory ids = this.readStrings(TREE, string.concat(".", list, "[*].id"));
        n = ids.length;
        uint256 clean = vm.snapshotState();
        for (uint256 i = 0; i < n; i++) {
            string memory records = row(list, i, ".records");
            if (!isEmpty(TREE, records)) {
                uint256[] memory epochs = this.readUints(TREE, string.concat(records, "[*].epoch"));
                bytes32[] memory roots = this.readWords(TREE, string.concat(records, "[*].root"));
                uint256[] memory counts = this.readUints(TREE, string.concat(records, "[*].count"));
                for (uint256 k = 0; k < epochs.length; k++) {
                    vm.store(A_SR, historyEpochSlot(epochs[k], 0), roots[k]);
                    vm.store(A_SR, historyEpochSlot(epochs[k], 1), bytes32(counts[k]));
                }
            }
            (bool ok, bytes memory ret) =
                A_SR.staticcall(this.readBytes(TREE, row(list, i, ".call")));
            assertTrue(ok, ids[i]);
            assertEq(ret, this.readBytes(TREE, row(list, i, ".output")), ids[i]);
            vm.revertToState(clean);
        }
    }

    // ---------------------------------------------------------------- open.json

    /// The golden calldata, block after block, on a registry that holds only the vectors' genesis words.
    function test_theGoldenOpenCalldata() public {
        address registry = makeAddr("registry of the vectors");
        vm.etch(registry, type(SealRegistry).runtimeCode);
        store(registry, OPEN, ".genesis");
        assertEq(bytes4(this.readBytes(OPEN, ".selector")), SealRegistry.open.selector);
        bytes32[] memory parents = this.readWords(OPEN, ".opens[*].parentHash");
        uint256[] memory counts = this.readUints(OPEN, ".opens[*].count");
        assertEq(parents.length, 8);
        for (uint256 i = 0; i < parents.length; i++) {
            bytes memory data = this.readBytes(OPEN, row("opens", i, ".calldata"));
            assertEq(headWord(data, 32), bytes32(uint256(0x440)), "offset of the update");
            assertEq(headWord(data, 33), parents[i], "parent hash");
            vm.prank(A_SYS);
            (bool ok, bytes memory ret) = registry.call(data);
            if (this.has(OPEN, row("opens", i, ".revert"))) {
                assertFalse(ok);
                assertEq(ret, abi.encodeWithSelector(ZeroParentHash.selector));
            } else {
                assertTrue(ok, row("opens", i, ""));
                vm.store(registry, fixedSlot("phase"), bytes32(uint256(2)));
            }
            assertEq(uint256(vm.load(registry, fixedSlot("history.count"))), counts[i]);
            string memory where = row("opens", i, ".history");
            assertHistory(registry, OPEN, where, where);
        }
    }

    function headWord(bytes memory data, uint256 i) internal pure returns (bytes32 w) {
        assembly ("memory-safe") {
            w := mload(add(add(data, 36), mul(i, 32)))
        }
    }
}
