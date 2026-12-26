// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Vm} from "forge-std/Vm.sol";
import {IERC20Metadata} from "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import {ERC20BridgeFactory} from "../../../src/nb2/erc20/ERC20BridgeFactory.sol";
import {ERC20BridgeVault} from "../../../src/nb2/erc20/ERC20BridgeVault.sol";
import {ERC20Config} from "../../../src/nb2/erc20/ERC20Config.sol";
import {ERC20BridgeVerifier} from "../../../src/nb2/erc20/generated/ERC20BridgeVerifier.sol";
import {ERC20FlatLineage} from "../../../src/nb2/erc20/generated/ERC20FlatLineage.sol";
import {ERC20VaultBase} from "../../../src/nb2/erc20/generated/ERC20VaultBase.sol";
import {FlatBindings} from "../../../src/nb2/verifier/flat/FlatBindings.sol";
import {FlatReceipts} from "../../../src/nb2/verifier/flat/FlatReceipts.sol";
import {BadPredecessor, FlatClaim, FlatVerdict} from "../../../src/nb2/verifier/flat/FlatTypes.sol";
import {IssuerDeployer} from "../../issuer/IssuerDeployer.sol";

/// Measures one token call the way a vault makes it: after cold or warm balance slots, under a gas limit.
contract TokenCallProbe {
    function run(address token, bytes calldata input, uint256 limit, address[] calldata warm)
        external
        returns (uint256 used)
    {
        for (uint256 i; i < warm.length; ++i) {
            IERC20Metadata(token).balanceOf(warm[i]);
        }
        uint256 start = gasleft();
        (bool ok, bytes memory result) = token.call{gas: limit}(input);
        used = start - gasleft();
        require(ok && result.length == 32);
    }
}

/// The issuer templates in the unmodified ERC20 vaults. As in ERC20BridgeTest, the verifier's verdict and the recovery
/// receipt are mocked. Custody, replay protection, sealing and the token are real.
///
/// Every top-level call is its own transaction (isolate), so each one starts with cold accounts and slots.
/// forge-config: default.isolate = true
contract ERC20IssuerTokensTest is IssuerDeployer {
    address private constant REGISTRY = 0xff00000000000000000000000000000000000002;
    address private constant RECIPIENT = address(0xcafe);
    bytes private constant OWNER =
        hex"d998788301410158210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    uint144 private constant QMAX = type(uint144).max;
    uint256 private constant SEGMENT = 64;
    uint256 private constant RECEIPT_LIMIT = 4_083;
    /// The wallet policy's transaction gas ceiling (bridge binding `ingress.gas`).
    uint256 private constant GAS_LIMIT = 24_000_000;

    FlatReceipts private receipts;
    ERC20BridgeVerifier private ordinary;
    ERC20BridgeFactory private factory;
    bytes private vaultInit;
    bytes private recoveryInit;
    /// Both templates with the longest name and symbol and the largest supply.
    IERC20Metadata[2] private tokens;

    function setUp() public {
        vm.etch(REGISTRY, hex"600200");
        receipts = FlatReceipts(deployCode("FlatReceipts.sol:FlatReceipts"));
        ERC20FlatLineage lineage = ERC20FlatLineage(
            deployCode("ERC20FlatLineage.sol:ERC20FlatLineage", abi.encode(receipts))
        );
        ordinary = ERC20BridgeVerifier(
            deployCode(
                "ERC20BridgeVerifier.sol:ERC20BridgeVerifier",
                abi.encode(
                    lineage,
                    address(lineage).codehash,
                    sha256("erc20 test semantic profile"),
                    REGISTRY.codehash
                )
            )
        );
        vaultInit = vm.getCode("ERC20BridgeVault.sol:ERC20BridgeVault");
        recoveryInit = vm.getCode("ERC20BridgeRecovery.sol:ERC20BridgeRecovery");
        factory = new ERC20BridgeFactory(
            ERC20Config.Chain(
                3, sha256("erc20 root"), sha256("erc20 execution"), 8, hex"80", 7, QMAX
            ),
            ERC20BridgeFactory.Release(
                ordinary,
                address(ordinary).codehash,
                ordinary.PROFILE_HASH(),
                sha256("erc20 generation"),
                keccak256(vaultInit),
                keccak256(recoveryInit),
                FlatBindings.ReleaseInputs(
                    bytes32(uint256(1)),
                    bytes32(uint256(2)),
                    bytes32(uint256(3)),
                    bytes32(uint256(4)),
                    bytes32(uint256(5)),
                    bytes32(uint256(6))
                ),
                11
            )
        );
        uint256 max = type(uint256).max;
        tokens[0] = _deployFixed(_text(64), _text(16), address(this), max);
        tokens[1] = _deployCapped(_text(64), _text(16), address(this), max, max, address(this));
    }

    // -------------------------------------------------------------------------------------------- bridge operations

    function testDepositAndEveryPayoutRoute() public {
        for (uint256 i; i < tokens.length; ++i) {
            _roundTrip(tokens[i], i == 0 ? "fixed" : "capped");
        }
    }

    function _roundTrip(IERC20Metadata token, string memory label) private {
        ERC20BridgeVault vault = _activate(token);
        token.approve(address(vault), QMAX);

        // The largest amount a vault can hold, into an empty vault.
        vm.recordLogs();
        vault.depositERC20(QMAX, QMAX, OWNER, keccak256("rho"));
        _record(label, "deposit", 2, 784);
        _checkVault(vault, token, 1, 0, 0, QMAX);

        // Each measured payout goes to an address without a balance.
        address user = address(0xa0000);
        _measureOrdinary(vault, _verdict(vault, 1, 0, user, QMAX / 2), label, "payout", 2, 590);
        assertEq(token.balanceOf(user), QMAX / 2);
        user = address(0xa0001);
        _measureRecovered(
            vault, _verdict(vault, 2, 0, user, QMAX / 4), label, "recovered_payout", 2, 590
        );
        assertEq(token.balanceOf(user), QMAX / 4);

        // Either route closes a segment. The second closing payout also empties the vault.
        _fillSegment(vault, 0, 3);
        user = address(0xa0002);
        _measureOrdinary(
            vault, _verdict(vault, SEGMENT, 0, user, 1), label, "sealing_payout", 3, 2_861
        );
        assertEq(token.balanceOf(user), 1);
        _checkVault(vault, token, 1, 1, 0, QMAX - QMAX / 2 - QMAX / 4 - 62);

        vm.roll(block.number + 11);
        _fillSegment(vault, 1, 1);
        user = address(0xa0003);
        uint256 rest = token.balanceOf(address(vault));
        _measureRecovered(
            vault,
            _verdict(vault, 2 * SEGMENT, 1, user, rest),
            label,
            "recovered_sealing_payout",
            3,
            2_861
        );
        assertEq(token.balanceOf(user), rest);
        _checkVault(vault, token, 1, 2, 0, 0);
    }

    function _fillSegment(ERC20BridgeVault vault, uint64 segment, uint256 first) private {
        for (uint256 i = first; i < SEGMENT; ++i) {
            _payOrdinary(vault, _verdict(vault, segment * SEGMENT + i, segment, RECIPIENT, 1));
        }
    }

    function _measureOrdinary(
        ERC20BridgeVault vault,
        FlatVerdict memory vd,
        string memory label,
        string memory step,
        uint256 logCount,
        uint256 length
    ) private {
        _mockOrdinary(vault, vd);
        vm.recordLogs();
        vault.redeem(abi.encode(vd.eta), vd.eta, vd.minSegment, "");
        _record(label, step, logCount, length);
    }

    function _measureRecovered(
        ERC20BridgeVault vault,
        FlatVerdict memory vd,
        string memory label,
        string memory step,
        uint256 logCount,
        uint256 length
    ) private {
        bytes memory packet = _recoveredPacket(vault, vd);
        vm.recordLogs();
        _call(vault, packet);
        _record(label, step, logCount, length);
    }

    /// Two issuers use the same name, symbol and supply. Nothing but the address tells their tokens apart.
    function testTokensWithTheSameSymbolAreIndependent() public {
        IERC20Metadata a = _deployFixed("Acme", "ACME", address(this), 1_000);
        IERC20Metadata b = _deployFixed("Acme", "ACME", address(this), 1_000);
        ERC20BridgeVault va = _activate(a);
        ERC20BridgeVault vb = _activate(b);
        _checkDistinct(va, vb);

        a.approve(address(va), 1_000);
        // An approval and a balance in A are worth nothing in B's vault.
        vm.expectRevert(ERC20BridgeVault.TokenCallFailed.selector);
        vb.depositERC20(100, 100, OWNER, bytes32(0));
        va.depositERC20(100, 100, OWNER, bytes32(0));
        b.approve(address(vb), 1_000);
        vb.depositERC20(30, 30, OWNER, bytes32(0));

        // B's vault refuses A's return on both routes, even when the verifier vouches for it.
        FlatVerdict memory vd = _verdict(va, 1, 0, RECIPIENT, 30);
        _mockOrdinary(vb, vd);
        vm.expectRevert(ERC20VaultBase.DomainMismatch.selector);
        vb.redeem(abi.encode(vd.eta), vd.eta, 0, "");
        bytes memory packet = _recoveredPacket(va, vd);
        vm.expectRevert(BadPredecessor.selector);
        _call(vb, packet);
        vd.domain = vb.domain();
        _mockOrdinary(vb, vd);
        vm.expectRevert(ERC20VaultBase.AssetMismatch.selector);
        vb.redeem(abi.encode(vd.eta), vd.eta, 0, "");
        _checkVault(vb, b, 1, 0, 0, 30);

        // A's payouts, a closed segment included, leave B's escrow and state alone. B still pays the same eta.
        _call(va, packet);
        for (uint256 eta = 2; eta <= SEGMENT; ++eta) {
            _payOrdinary(va, _verdict(va, eta, 0, RECIPIENT, 1));
        }
        _checkVault(va, a, 1, 1, 0, 7);
        _checkVault(vb, b, 1, 0, 0, 30);
        assertEq(b.balanceOf(RECIPIENT), 0);
        _payOrdinary(vb, _verdict(vb, 1, 0, RECIPIENT, 30));
        assertEq(b.balanceOf(RECIPIENT), 30);
        _checkVault(va, a, 1, 1, 0, 7);
    }

    function _checkDistinct(ERC20BridgeVault a, ERC20BridgeVault b) private view {
        assertTrue(address(a) != address(b));
        assertTrue(a.RECOVERY() != b.RECOVERY());
        assertTrue(a.domain() != b.domain());
        ERC20Config.Config memory ca = ERC20Config.decode(a.config());
        ERC20Config.Config memory cb = ERC20Config.decode(b.config());
        assertTrue(ca.base.asset != cb.base.asset);
        assertTrue(ca.base.aid != cb.base.aid);
        assertTrue(ca.base.ty != cb.base.ty);
    }

    // -------------------------------------------------------------------------------------------- token call bounds

    /// The vault gives a balance read 30,000 gas and a transfer 150,000. The figures include the call itself.
    function testTokenCallGas() public {
        for (uint256 i; i < tokens.length; ++i) {
            string memory label = i == 0 ? "fixed" : "capped";
            (uint256 read, uint256 cold, uint256 warm) = _worstTokenCalls(tokens[i]);
            vm.snapshotValue("ERC20IssuerTokens", string.concat(label, "_call_balanceOf"), read);
            vm.snapshotValue("ERC20IssuerTokens", string.concat(label, "_call_transfer_cold"), cold);
            vm.snapshotValue("ERC20IssuerTokens", string.concat(label, "_call_transfer_warm"), warm);
            assertLt(read, 7_500);
            assertLt(cold, 42_500);
            assertLt(warm, cold);
        }
    }

    /// Tries every combination that changes a storage cost: an empty or used recipient, a sender that keeps or spends
    /// its balance, an allowance that is used up or not, and small or large amounts. An unlimited allowance is cheaper.
    function _worstTokenCalls(IERC20Metadata token)
        private
        returns (uint256 read, uint256 cold, uint256 warm)
    {
        TokenCallProbe probe = new TokenCallProbe();
        uint256 balanceLimit = 30_000;
        uint256 transferLimit = 150_000;
        read = probe.run(
            address(token),
            abi.encodeCall(token.balanceOf, (address(this))),
            balanceLimit,
            new address[](0)
        );
        for (uint256 n; n < 48; ++n) {
            uint256 amount = n & 1 == 0 ? 1 : QMAX;
            address to = address(uint160(0x10000 + n));
            address from = address(uint160(0x20000 + n));
            address[] memory touched = new address[](n & 2 == 0 ? 0 : 2);
            if (touched.length != 0) (touched[0], touched[1]) = (from, to);
            if (n & 4 != 0) token.transfer(to, 1);
            uint256 balance = n & 8 == 0 ? amount : amount + 1;

            // transferFrom is the deposit's call and transfer is the payout's.
            bytes memory input;
            if (n < 32) {
                token.transfer(from, balance);
                vm.prank(from);
                token.approve(address(probe), n & 16 == 0 ? amount : amount + 1);
                input = abi.encodeCall(token.transferFrom, (from, to, amount));
            } else {
                if (touched.length != 0) touched[0] = address(probe);
                _setBalance(token, address(probe), balance);
                input = abi.encodeCall(token.transfer, (to, amount));
            }
            uint256 used = probe.run(address(token), input, transferLimit, touched);
            if (touched.length == 0) cold = used > cold ? used : cold;
            else warm = used > warm ? used : warm;
        }
    }

    function _setBalance(IERC20Metadata token, address account, uint256 target) private {
        uint256 current = token.balanceOf(account);
        if (current < target) {
            token.transfer(account, target - current);
        } else if (current > target) {
            vm.prank(account);
            token.transfer(address(this), current - target);
        }
    }

    // -------------------------------------------------------------------------------------------- helpers

    function _activate(IERC20Metadata token) private returns (ERC20BridgeVault) {
        (address vault,,) = factory.activate(address(token), vaultInit, recoveryInit);
        return ERC20BridgeVault(vault);
    }

    function _checkVault(
        ERC20BridgeVault vault,
        IERC20Metadata token,
        uint64 deposits,
        uint64 segment,
        uint16 population,
        uint256 outstanding
    ) private view {
        (uint64 n, uint64 c, uint16 m, uint256 q,,) = vault.state();
        assertEq(n, deposits);
        assertEq(c, segment);
        assertEq(m, population);
        assertEq(q, outstanding);
        assertEq(token.balanceOf(address(vault)), outstanding);
    }

    function _verdict(
        ERC20BridgeVault vault,
        uint256 eta,
        uint64 segment,
        address recipient,
        uint256 amount
    ) private view returns (FlatVerdict memory) {
        return FlatVerdict(vault.domain(), bytes32(eta), segment, vault.ASSET(), recipient, amount);
    }

    function _mockOrdinary(ERC20BridgeVault vault, FlatVerdict memory vd) private {
        vm.mockCall(
            address(ordinary),
            abi.encodeCall(ordinary.verifyReturn, (vault.config(), abi.encode(vd.eta))),
            abi.encode(vd)
        );
    }

    function _payOrdinary(ERC20BridgeVault vault, FlatVerdict memory vd) private {
        _mockOrdinary(vault, vd);
        vault.redeem(abi.encode(vd.eta), vd.eta, vd.minSegment, "");
    }

    /// A settlement packet for a mocked `NB2Complete11` receipt of the vault's recovery contract.
    function _recoveredPacket(ERC20BridgeVault vault, FlatVerdict memory vd)
        private
        returns (bytes memory)
    {
        bytes32 pageRoot = keccak256("page root");
        bytes32[] memory topics = new bytes32[](2);
        topics[0] = keccak256(
            "NB2Complete11(bytes32,uint64,bytes32,bytes32,uint64,bytes32,address,uint256)"
        );
        topics[1] = FlatBindings.session(
            vault.RECOVERY_GENERATION(),
            vault.domain(),
            address(vault),
            vault.RECOVERY(),
            vault.RECOVERY_RUNTIME(),
            vault.RECOVERY_PINS(),
            14,
            pageRoot
        );
        bytes memory proof = abi.encode(vd.eta);
        vm.mockCall(
            address(receipts),
            abi.encodeCall(
                receipts.receipt, (FlatReceipts.ReceiptEnv(3, 8, hex"80", vault.RECOVERY()), proof)
            ),
            abi.encode(FlatClaim(0, 0, hex"c1a1"), topics, abi.encode(uint64(1), vd))
        );
        vm.mockCall(
            address(0x0100),
            abi.encodePacked(uint32(0x02010001)),
            abi.encode(uint256(2), uint256(1))
        );
        return abi.encodeWithSignature(
            "redeemRecovered(bytes)",
            abi.encodePacked(
                uint16(0x0102),
                uint64(14),
                pageRoot,
                uint8(1),
                uint32(proof.length),
                proof,
                uint16(0)
            )
        );
    }

    function _call(ERC20BridgeVault vault, bytes memory input) private {
        (bool ok, bytes memory reason) = address(vault).call(input);
        if (!ok) {
            assembly ("memory-safe") { revert(add(reason, 32), mload(reason)) }
        }
    }

    /// Records the last transaction's gas and checks its receipt against the expected length and the limit.
    function _record(string memory label, string memory step, uint256 logCount, uint256 length)
        private
    {
        uint256 gasUsed = vm.lastFrameGas().gasTotalUsed;
        assertLe(gasUsed, GAS_LIMIT);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, logCount);
        uint256 measured = _receiptLength(logs);
        assertEq(measured, length);
        assertLe(measured, RECEIPT_LIMIT);
        string memory name = string.concat(label, "_", step);
        vm.snapshotValue("ERC20IssuerTokens", string.concat(name, "_gas"), gasUsed);
        vm.snapshotValue("ERC20IssuerTokens", string.concat(name, "_receipt_bytes"), measured);
    }

    /// The type 2 receipt [status, cumulative gas, bloom, logs] with the widest cumulative gas, as the limit counts it.
    function _receiptLength(Vm.Log[] memory logs) private pure returns (uint256) {
        uint256 size;
        for (uint256 i; i < logs.length; ++i) {
            size += _list(21 + _list(33 * logs[i].topics.length) + _list(logs[i].data.length));
        }
        return 1 + _list(1 + 9 + 259 + _list(size));
    }

    /// The RLP length of a list, or of a string longer than one byte, with this payload length.
    function _list(uint256 payload) private pure returns (uint256) {
        if (payload < 56) return 1 + payload;
        return payload < 256 ? 2 + payload : 3 + payload;
    }
}
