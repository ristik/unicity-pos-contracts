// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Vm} from "forge-std/Vm.sol";
import {B1Layout} from "../../../src/B1Layout.sol";
import {SealRegistry} from "../../../src/SealRegistry.sol";
import {ERC20FlatLineage} from "../../../src/nb2/erc20/generated/ERC20FlatLineage.sol";
import {ERC20VectorOrdinary} from "../erc20/ERC20Proofs.t.sol";
import {CertBatchDouble} from "../verifier/Nb2Doubles.sol";
import {FlatHarness} from "./FlatHarness.sol";

/// @notice Cases of bft-core testvectors/nb2-fresh-history-v1, staged by script/nb2/stage-fresh.py. Each case runs on the state of its own
///         block: the registry with the case's imported tip and its records, and a certificate batch that knows the same epochs.
abstract contract FreshHarness is FlatHarness {
    string internal constant FRESH = "test/nb2/flat/generated/fresh/";

    struct Context {
        bytes gamma;
        bytes32 domain;
        bytes32 salt;
        bytes32 pins;
        address recovery;
        bytes32 runtime;
        address vault;
    }

    struct Head {
        string id;
        bool erc20;
        uint256 tip;
        string history;
        string refusal;
    }

    Context internal nativeContext;
    Context internal erc20Context;
    ERC20FlatLineage internal erc20Lineage;
    ERC20VectorOrdinary internal erc20Ordinary;

    function setUp() public virtual override {
        super.setUp();
        vm.etch(REGISTRY, type(SealRegistry).runtimeCode);
        nativeContext = _context("native");
        erc20Context = _context("erc20");
        assertEq(nativeContext.gamma, gamma);
        assertEq(nativeContext.recovery, RECOVERY);
        erc20Lineage = ERC20FlatLineage(
            deployCode("ERC20FlatLineage.sol:ERC20FlatLineage", abi.encode(receipts))
        );
        erc20Ordinary = ERC20VectorOrdinary(
            deployCode("ERC20Proofs.t.sol:ERC20VectorOrdinary", abi.encode(erc20Lineage))
        );
        deployCodeTo(
            "ERC20Proofs.t.sol:ERC20VectorRecovery",
            abi.encode(
                erc20Ordinary.vectorConfig(erc20Context.gamma),
                uint64(31337),
                erc20Lineage,
                receipts
            ),
            erc20Context.recovery
        );
    }

    function _context(string memory name) private view returns (Context memory c) {
        bytes memory raw = vm.readFileBinary(string.concat(FRESH, "contexts/", name, ".bin"));
        bytes memory f;
        uint256 pos;
        (c.gamma, pos) = _field(raw, 0);
        (f, pos) = _field(raw, pos);
        c.domain = bytes32(f);
        (f, pos) = _field(raw, pos);
        c.salt = bytes32(f);
        (f, pos) = _field(raw, pos);
        c.pins = bytes32(f);
        (f, pos) = _field(raw, pos);
        c.recovery = address(bytes20(f));
        (f, pos) = _field(raw, pos);
        c.runtime = bytes32(f);
        (f, pos) = _field(raw, pos);
        c.vault = address(bytes20(f));
        assertEq(pos, raw.length);
        assertEq(c.domain, sha256(c.gamma));
    }

    function _head(bytes memory raw) internal pure returns (Head memory h, uint256 pos) {
        bytes memory f;
        (f, pos) = _field(raw, 0);
        h.id = string(f);
        (f, pos) = _field(raw, pos);
        h.erc20 = keccak256(f) == keccak256("erc20");
        (f, pos) = _field(raw, pos);
        h.tip = uint256(bytes32(f));
        (f, pos) = _field(raw, pos);
        h.history = string(f);
        (f, pos) = _field(raw, pos);
        h.refusal = string(f);
    }

    /// @dev Calls `each` for every case of a folder, on the state of its block. The authorities are loaded once for each tip.
    function _cases(string memory folder, function(bytes memory, Head memory, uint256) each)
        internal
        returns (uint256 count)
    {
        vm.pauseGasMetering();
        Vm.DirEntry[] memory files = vm.readDir(string.concat(FRESH, folder));
        uint256 clean = vm.snapshotState();
        for (uint256 tip = 2; tip <= 6; ++tip) {
            uint256 loaded;
            for (uint256 i; i < files.length; ++i) {
                bytes memory raw = vm.readFileBinary(files[i].path);
                (Head memory h, uint256 pos) = _head(raw);
                if (h.tip != tip) continue;
                if (loaded == 0) {
                    _loadTip(tip);
                    loaded = vm.snapshotState();
                }
                _loadHistory(h.history, tip);
                each(raw, h, pos);
                ++count;
                assertTrue(vm.revertToState(loaded));
            }
            assertTrue(vm.revertToState(clean));
        }
        assertEq(count, files.length);
    }

    function _loadTip(uint256 tip) internal {
        bytes memory rows =
            vm.readFileBinary(string.concat(FRESH, "registry/", vm.toString(tip), ".bin"));
        for (uint256 p; p < rows.length; p += 64) {
            vm.store(REGISTRY, _word(rows, p), _word(rows, p + 32));
        }
        assertEq(_read(B1Layout.F_IMPORTED_TIP), tip);
        CertBatchDouble batch = CertBatchDouble(payable(address(0x0100)));
        batch.nb2Reset(_read(B1Layout.F_NETWORK));
        for (uint256 e = _read(B1Layout.F_GENESIS_EPOCH); e <= tip; ++e) {
            assertEq(_entry(e, 0), 1);
            batch.nb2Epoch(e, _entry(e, 4), _entry(e, 5), _entry(e, 10));
            assertEq(_entry(e, 6) == 1, e != tip);
            uint256 members = _entry(e, 9);
            for (uint256 j; j < members; ++j) {
                bytes memory id = abi.encode(
                    _member(e, j, 1), _member(e, j, 2), _member(e, j, 3), _member(e, j, 4)
                );
                uint256 length = _member(e, j, 0);
                assembly ("memory-safe") { mstore(id, length) }
                batch.nb2Member(
                    e, id, abi.encodePacked(_member(e, j, 5), bytes1(bytes32(_member(e, j, 6))))
                );
                batch.nb2MemberWeight(e, j, _member(e, j, 7));
            }
        }
    }

    /// @dev The records a block with this tip already has.
    function _loadHistory(string memory name, uint256 tip) internal {
        bytes memory rows = vm.readFileBinary(string.concat(FRESH, "history/", name, ".bin"));
        for (uint256 p; p < rows.length; p += 96) {
            if (uint256(_word(rows, p)) > tip) continue;
            vm.store(REGISTRY, _word(rows, p + 32), _word(rows, p + 64));
        }
    }

    function _read(bytes32 slot) private view returns (uint256) {
        return uint256(vm.load(REGISTRY, slot));
    }

    function _entry(uint256 epoch, uint256 field) private view returns (uint256) {
        return _read(B1Layout.entrySlot(epoch, field));
    }

    function _member(uint256 epoch, uint256 index, uint256 field) private view returns (uint256) {
        return _read(B1Layout.memberSlot(epoch, index, field));
    }

    /// @dev One call of a recovery contract with its complete outcome.
    function _outcome(Head memory h, bytes memory input, bytes memory topics, bytes memory data)
        internal
    {
        address target = h.erc20 ? erc20Context.recovery : RECOVERY;
        vm.recordLogs();
        (bool ok, bytes memory out) = target.call(input);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (bytes(h.refusal).length != 0) {
            assertFalse(ok, h.id);
            assertEq(out, _error(h), h.id);
            assertEq(logs.length, 0, h.id);
            return;
        }
        assertTrue(ok, string.concat(h.id, vm.toString(out)));
        assertEq(out.length, 0, h.id);
        assertEq(logs.length, 1, h.id);
        assertEq(logs[0].emitter, target, h.id);
        assertEq(logs[0].topics.length, 2, h.id);
        assertEq(abi.encodePacked(logs[0].topics[0], logs[0].topics[1]), topics, h.id);
        assertEq(logs[0].data, data, h.id);
    }

    function _error(Head memory h) internal pure returns (bytes memory) {
        return abi.encodePacked(bytes4(keccak256(bytes(string.concat(h.refusal, "()")))));
    }
}
