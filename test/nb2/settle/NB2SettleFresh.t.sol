// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Vm} from "forge-std/Vm.sol";
import {NB2Config} from "../../../src/nb2/NB2Config.sol";
import {ERC20BridgeVault} from "../../../src/nb2/erc20/ERC20BridgeVault.sol";
import {ERC20Config} from "../../../src/nb2/erc20/ERC20Config.sol";
import {ERC20Context} from "../../../src/nb2/erc20/ERC20Context.sol";
import {FlatBindings} from "../../../src/nb2/verifier/flat/FlatBindings.sol";
import {HostileToken} from "../erc20/ERC20Bridge.t.sol";
import {FreshHarness} from "../flat/FreshHarness.sol";
import {CorpusVault11} from "./NB2Settle.t.sol";

interface ICorpusGraph {
    function vaultContext() external view returns (ERC20Context.Vault memory);
    function erc20Bindings() external view returns (bytes32 generation, bytes32 pins, address);
}

/// @dev As CorpusVault11: the reference configuration has placeholder digests, so only the binding and the runtime check change.
contract CorpusERC20Vault is ERC20BridgeVault {
    function _bindRecovery(address, bytes32, NB2Config.Config memory)
        internal
        view
        override
        returns (bytes32, bytes32, address)
    {
        return ICorpusGraph(msg.sender).erc20Bindings();
    }

    function _recoveryIntact() internal pure override returns (bool) {
        return true;
    }
}

/// @notice The shared payments from recovered receipts, native and ERC20: by path, by a fresh certificate and with faults.
contract NB2SettleFreshTest is FreshHarness {
    uint256 private constant K = 64;
    bytes32 private constant PAID = keccak256("Paid(bytes32,address,uint256)");
    bytes32 private constant ALREADY_PAID = keccak256("AlreadyPaid(bytes32)");

    HostileToken private token;

    function setUp() public override {
        super.setUp();
        vm.etch(address(0xf201), address(receipts).code);
        // The reference configurations pin the hashes of these placeholders as the ordinary verifiers' runtime hashes.
        vm.etch(address(0xf203), hex"600000");
        vm.etch(address(bytes20(keccak256("fixture-verifier"))), "fixture-verifier-code");
        bytes32 profile = sha256(vm.readFileBinary(string.concat(DIR, "semantic-profile.bin")));
        deployCodeTo(
            "NB2Settle.t.sol:CorpusVault11",
            abi.encode(gamma, RECOVERY, nativeContext.runtime, profile, uint64(0)),
            nativeContext.vault
        );
        deployCodeTo("NB2SettleFresh.t.sol:CorpusERC20Vault", erc20Context.vault);
        token = HostileToken(ERC20BridgeVault(erc20Context.vault).TOKEN());
        vm.etch(address(token), type(HostileToken).runtimeCode);
    }

    function vaultContext() external view returns (ERC20Context.Vault memory) {
        return ERC20Context.Vault(
            erc20Context.gamma,
            erc20Context.recovery,
            erc20Context.runtime,
            ERC20Config.decode(erc20Context.gamma).base.profile,
            0
        );
    }

    function erc20Bindings() external view returns (bytes32, bytes32, address) {
        return (
            FlatBindings.generation(erc20Context.salt, erc20Context.domain),
            erc20Context.pins,
            address(0xf201)
        );
    }

    function testSettlements() external {
        assertEq(_cases("settlements", _settle), 12);
    }

    function _settle(bytes memory raw, Head memory h, uint256 pos) private {
        bytes memory input;
        bytes memory start;
        bytes memory end;
        bytes memory paid;
        (input, pos) = _field(raw, pos);
        (start, pos) = _field(raw, pos);
        (end, pos) = _field(raw, pos);
        (paid, pos) = _field(raw, pos);
        assertEq(pos, raw.length);
        address vault = h.erc20 ? erc20Context.vault : nativeContext.vault;
        address recipient = address(0x96f21e5603aff0A874383f28d66b2f68e6B51e2d);
        _install(h.erc20, vault, recipient, start);
        _assertState(h, vault, recipient, start);
        vm.recordLogs();
        (bool ok, bytes memory out) = vault.call(input);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        if (bytes(h.refusal).length != 0) {
            assertFalse(ok, h.id);
            assertEq(out, _error(h), h.id);
            assertEq(logs.length, 0, h.id);
            _assertState(h, vault, recipient, start);
            return;
        }
        assertTrue(ok, string.concat(h.id, vm.toString(out)));
        assertEq(logs.length, 1, h.id);
        assertEq(logs[0].emitter, vault, h.id);
        assertEq(
            abi.encode(logs[0].topics[0], logs[0].topics[1], logs[0].topics[2], logs[0].data),
            abi.encode(PAID, _word(paid, 0), _word(paid, 32), abi.encode(_word(paid, 64))),
            h.id
        );
        _assertState(h, vault, recipient, end);
        // The same redemption doesn't pay twice.
        (ok, out) = vault.call(input);
        assertFalse(ok, h.id);
        assertEq(out, abi.encodePacked(bytes4(ALREADY_PAID), _word(paid, 0)), h.id);
    }

    /// @dev A staged state: deposits, segment, population, liability, the two balances, the two heads, then the identifiers of the
    ///      current segment and of the one before it.
    function _install(bool erc20, address vault, address recipient, bytes memory s) private {
        uint256 c = uint256(_word(s, 32));
        uint256 m = uint256(_word(s, 64));
        vm.store(
            vault,
            bytes32(0),
            bytes32((uint256(_word(s, 0)) << 200) | (c << 152) | (m << 144) | uint256(_word(s, 96)))
        );
        vm.store(vault, bytes32(1 + (c & 1)), _word(s, 192));
        vm.store(vault, bytes32(1 + ((c & 1) ^ 1)), _word(s, 224));
        uint256[2] memory tags;
        for (uint256 i; i < (s.length - 256) / 32; ++i) {
            uint256 p = i < m ? c & 1 : (c & 1) ^ 1;
            uint256 place = i < m ? i : i - m;
            bytes32 id = _word(s, 256 + 32 * i);
            vm.store(vault, bytes32(16 + p * K + place), id);
            tags[p] |= (uint256(id) >> 252) << (4 * place);
        }
        vm.store(vault, bytes32(uint256(3)), bytes32(tags[0]));
        vm.store(vault, bytes32(uint256(4)), bytes32(tags[1]));
        if (erc20) {
            token.rebase(vault, uint256(_word(s, 128)));
            token.rebase(recipient, uint256(_word(s, 160)));
        } else {
            vm.deal(vault, uint256(_word(s, 128)));
            vm.deal(recipient, uint256(_word(s, 160)));
        }
    }

    function _assertState(Head memory h, address vault, address recipient, bytes memory s)
        private
        view
    {
        (uint64 n, uint64 c, uint16 m, uint256 q, bytes32 head, bytes32 previous) =
            CorpusVault11(payable(vault)).state();
        uint256 mine = h.erc20 ? token.balanceOf(vault) : vault.balance;
        uint256 theirs = h.erc20 ? token.balanceOf(recipient) : recipient.balance;
        bytes memory ids;
        for (uint256 i; i < (s.length - 256) / 32; ++i) {
            uint256 p = i < m ? c & 1 : (c & 1) ^ 1;
            ids = bytes.concat(ids, vm.load(vault, bytes32(16 + p * K + (i < m ? i : i - m))));
        }
        assertEq(bytes.concat(abi.encode(n, c, m, q, mine, theirs, head, previous), ids), s, h.id);
    }
}
