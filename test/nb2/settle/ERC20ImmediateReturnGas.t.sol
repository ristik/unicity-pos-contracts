// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {ERC20} from "openzeppelin-contracts/contracts/token/ERC20/ERC20.sol";
import {ERC20Config} from "../../../src/nb2/erc20/ERC20Config.sol";
import {ERC20Context} from "../../../src/nb2/erc20/ERC20Context.sol";
import {ERC20FlatLineage} from "../../../src/nb2/erc20/generated/ERC20FlatLineage.sol";
import {FlatBindings} from "../../../src/nb2/verifier/flat/FlatBindings.sol";
import {FlatVerdict, FlatWire} from "../../../src/nb2/verifier/flat/FlatTypes.sol";
import {ERC20VectorOrdinary} from "../erc20/ERC20Proofs.t.sol";
import {CertBatchDouble} from "../verifier/Nb2Doubles.sol";
import {PathHarness} from "../flat/PathHarness.sol";
import {MeteredCertBatch, MeteredMembership} from "./NB2ImmediateReturnGas.t.sol";
import {CorpusERC20Vault} from "./NB2SettleFresh.t.sol";

contract PlainToken is ERC20 {
    constructor() ERC20("Plain", "PLN") {}
}

/// @notice As NB2ImmediateReturnGasTest, for an ordinary ERC20 token. The approval is an earlier transaction, without a limit. The
///         evidence comes from the bft-core reference (script/nb2-erc20/README.md).
contract ERC20ImmediateReturnGasTest is PathHarness {
    string private constant FILES = "test/nb2/erc20/immediate/";
    address private constant VERIFIER = address(bytes20(keccak256("fixture-verifier")));
    uint256 private constant K = 64;
    /// The wallet policy's transaction gas ceiling (bridge binding `ingress.gas`).
    uint256 private constant GAS_LIMIT = 24_000_000;

    bytes private config20;
    CorpusERC20Vault private vault;
    address private lineage20;
    address private token;

    function setUp() public override {
        super.setUp();
        config20 = vm.readFileBinary(string.concat(FILES, "gamma.bin"));
        lineage20 = deployCode("ERC20FlatLineage.sol:ERC20FlatLineage", abi.encode(receipts));
        ERC20VectorOrdinary ordinary20 = ERC20VectorOrdinary(
            deployCode(
                "ERC20Proofs.t.sol:ERC20VectorOrdinary", abi.encode(ERC20FlatLineage(lineage20))
            )
        );
        vm.etch(address(0xf201), address(receipts).code);
        // The reference configuration pins the hash of this placeholder as the ordinary verifier's runtime hash.
        vm.etch(VERIFIER, "fixture-verifier-code");
        vault = CorpusERC20Vault(ERC20Config.decode(config20).base.vault);
        deployCodeTo("NB2SettleFresh.t.sol:CorpusERC20Vault", address(vault));
        vm.etch(VERIFIER, address(ordinary20).code);
        token = vault.TOKEN();
        vm.etch(token, type(PlainToken).runtimeCode);
        vm.etch(address(0xce47), type(CertBatchDouble).runtimeCode);
        vm.etch(address(0x0100), type(MeteredCertBatch).runtimeCode);
        vm.etch(address(0x0102), type(MeteredMembership).runtimeCode);
    }

    /// @dev The vault's constructor asks its deployer for this and the next one.
    function vaultContext() external view returns (ERC20Context.Vault memory) {
        return ERC20Context.Vault(
            config20,
            RECOVERY,
            keccak256("recovery runtime"),
            ERC20Config.decode(config20).base.profile,
            0
        );
    }

    function erc20Bindings() external view returns (bytes32, bytes32, address) {
        ERC20Config.Config memory c = ERC20Config.decode(config20);
        return (FlatBindings.generation(c.generation, sha256(config20)), c.pins, address(0xf201));
    }

    function _evidence() private view returns (bytes memory evidence) {
        evidence = vm.readFileBinary(string.concat(FILES, "evidence.bin"));
        bytes2 version = bytes2(FlatWire.VERSION);
        evidence[4] = version[0];
        evidence[5] = version[1];
    }

    function _cool(address recipient) private {
        address[9] memory all = [
            address(vault),
            VERIFIER,
            lineage20,
            address(receipts),
            token,
            recipient,
            address(0x0100),
            address(0x0102),
            REGISTRY
        ];
        for (uint256 i; i < all.length; ++i) {
            vm.cool(all[i]);
        }
    }

    /// @param ceiling of the whole flow: a little above the measured gas
    function _measure(string memory name, bytes memory evidence, uint256 ceiling) private {
        _measureAt(name, evidence, ceiling, 10);
    }

    function _measureAt(
        string memory name,
        bytes memory evidence,
        uint256 ceiling,
        uint256 population
    ) private returns (uint64) {
        FlatVerdict memory v = abi.decode(
            vm.readFileBinary(string.concat(FILES, "verdict.bin")), (FlatVerdict)
        );
        uint256 c = v.minSegment;
        for (uint256 i; i < 2 * K; ++i) {
            vm.store(address(vault), bytes32(16 + i), keccak256(abi.encode("earlier", i)));
        }
        for (uint256 i = 1; i < 5; ++i) {
            vm.store(address(vault), bytes32(i), keccak256(abi.encode("word", i)));
        }
        if (population == K - 1) {
            for (uint256 p; p < 2; ++p) {
                uint256 tags;
                for (uint256 i; i < K; ++i) {
                    uint256 id = uint256(vm.load(address(vault), bytes32(16 + p * K + i)));
                    tags |= (id >> 252) << (4 * i);
                }
                vm.store(address(vault), bytes32(3 + p), bytes32(tags));
            }
        }
        vm.store(
            address(vault),
            bytes32(0),
            bytes32((uint256(3) << 200) | (c << 152) | (population << 144) | (v.amount * 2))
        );
        deal(token, address(vault), v.amount * 2);
        deal(token, v.recipient, 1);
        deal(token, address(this), v.amount * 2);
        ERC20(token).approve(address(vault), type(uint256).max);

        bytes memory owner =
            hex"d99878830141015821021111111111111111111111111111111111111111111111111111111111111111";
        _cool(v.recipient);
        vault.depositERC20(v.amount, v.amount, owner, keccak256("secret"));
        uint256 deposited = vm.lastFrameGas().gasTotalUsed;

        _cool(v.recipient);
        vault.redeem(evidence, v.eta, v.minSegment, "");
        uint256 returned = vm.lastFrameGas().gasTotalUsed;
        assertEq(ERC20(token).balanceOf(v.recipient), 1 + v.amount);

        emit log_named_uint(string.concat(name, " evidence bytes"), evidence.length);
        emit log_named_uint(string.concat(name, " deposit"), deposited);
        emit log_named_uint(string.concat(name, " return"), returned);
        emit log_named_uint(string.concat(name, " deposit and return"), deposited + returned);
        assertLe(deposited + returned, ceiling);
        return uint64(c);
    }

    function testImmediateReturn() external {
        _measure("erc20", _evidence(), 815_000);
    }

    function testImmediateReturnWithOneCertificate() external {
        _measure("erc20, one certificate", this.oneCertificate(_evidence()), 775_000);
    }

    /// @dev The closing payment of a full 64-payment segment pays and seals within the policy gas ceiling.
    function testImmediateReturnAtClosingSegment() external {
        uint64 beforeSegment = _measureAt("erc20 closing", _evidence(), GAS_LIMIT, 63);
        (, uint64 segment, uint16 population,,,) = vault.state();
        assertEq(segment, beforeSegment + 1, "segment");
        assertEq(population, 0, "population");
    }
}
