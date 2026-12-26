// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {NativeBridgeVault11} from "../../../src/nb2/NativeBridgeVault11.sol";
import {FlatVerdict, FlatWire} from "../../../src/nb2/verifier/flat/FlatTypes.sol";
import {CertBatchDouble} from "../verifier/Nb2Doubles.sol";
import {PathHarness} from "../flat/PathHarness.sol";
import {CorpusVault11} from "./NB2Settle.t.sol";

/// @dev Accepts every certificate batch and uses exactly the native charge for it. The verdicts themselves are tested by the
///      vector suites with the checking double.
contract MeteredCertBatch {
    address private constant SCHEDULE = address(0xce47);

    fallback(bytes calldata req) external returns (bytes memory) {
        uint256 start = gasleft();
        (uint256 charge,,,,,) = CertBatchDouble(payable(SCHEDULE)).nb2Schedule(req);
        require(start - gasleft() < charge, "schedule costs more than the charge");
        while (start - gasleft() + 400 < charge) {}
        return abi.encode(uint256(2), uint256(1));
    }
}

/// @dev Accepts every membership proof and uses the native charge 2,000 + 16 L + 250 (1 + d).
contract MeteredMembership {
    fallback(bytes calldata req) external returns (bytes memory) {
        uint256 start = gasleft();
        uint256 siblings = (req.length - 136) / 32;
        uint256 charge = 2000 + 16 * req.length + 250 * (1 + siblings);
        while (start - gasleft() + 400 < charge) {}
        return abi.encode(uint256(1), uint256(1));
    }
}

/// @notice Transaction gas of the flow a wallet runs in one go: the deposit, and the return of the token minted from it with every
///         certificate of the current epoch. The precompiles use their native charge. Every account and slot is cold, the vault's
///         slots hold values of an earlier segment and the recipient exists.
contract NB2ImmediateReturnGasTest is PathHarness {
    address private constant VAULT = address(0xf200);
    address private constant VERIFIER = address(0xf203);
    uint256 private constant K = 64;
    /// The wallet policy's transaction gas ceiling (bridge binding `ingress.gas`).
    uint256 private constant GAS_LIMIT = 24_000_000;

    function setUp() public override {
        super.setUp();
        vm.etch(address(0xf201), address(receipts).code);
        // The reference configuration pins Kec(0x600000) as the ordinary verifier's runtime hash.
        vm.etch(VERIFIER, hex"600000");
        bytes32 profile = sha256(vm.readFileBinary(string.concat(DIR, "semantic-profile.bin")));
        deployCodeTo(
            "NB2Settle.t.sol:CorpusVault11",
            abi.encode(gamma, RECOVERY, keccak256(hex"600300"), profile, uint64(0)),
            VAULT
        );
        vm.etch(VERIFIER, address(ordinary).code);
        vm.etch(address(0xce47), type(CertBatchDouble).runtimeCode);
        vm.etch(address(0x0100), type(MeteredCertBatch).runtimeCode);
        vm.etch(address(0x0102), type(MeteredMembership).runtimeCode);
    }

    function _evidence(string memory name) private view returns (bytes memory evidence) {
        evidence = vm.readFileBinary(string.concat(_path(name), "evidence.bin"));
        bytes2 version = bytes2(FlatWire.VERSION);
        evidence[4] = version[0];
        evidence[5] = version[1];
    }

    function _cool(address recipient) private {
        address[8] memory all = [
            VAULT,
            VERIFIER,
            address(lineage),
            address(receipts),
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
            vm.readFileBinary(string.concat(_path(name), "verdict.bin")), (FlatVerdict)
        );
        uint256 c = v.minSegment;
        for (uint256 i; i < 2 * K; ++i) {
            vm.store(VAULT, bytes32(16 + i), keccak256(abi.encode("earlier", i)));
        }
        for (uint256 i = 1; i < 5; ++i) {
            vm.store(VAULT, bytes32(i), keccak256(abi.encode("word", i)));
        }
        if (population == K - 1) {
            for (uint256 p; p < 2; ++p) {
                uint256 tags;
                for (uint256 i; i < K; ++i) {
                    uint256 id = uint256(vm.load(VAULT, bytes32(16 + p * K + i)));
                    tags |= (id >> 252) << (4 * i);
                }
                vm.store(VAULT, bytes32(3 + p), bytes32(tags));
            }
        }
        vm.store(
            VAULT,
            bytes32(0),
            bytes32((uint256(3) << 200) | (c << 152) | (population << 144) | (v.amount * 2))
        );
        vm.deal(VAULT, v.amount * 2);
        vm.deal(v.recipient, 1);
        vm.deal(address(this), 10 ether);

        bytes memory owner =
            hex"d99878830141015821021111111111111111111111111111111111111111111111111111111111111111";
        _cool(v.recipient);
        NativeBridgeVault11(payable(VAULT)).deposit{value: v.amount}(owner, keccak256("secret"));
        uint256 deposited = vm.lastFrameGas().gasTotalUsed;

        _cool(v.recipient);
        NativeBridgeVault11(payable(VAULT)).redeem(evidence, v.eta, v.minSegment, "");
        uint256 returned = vm.lastFrameGas().gasTotalUsed;
        assertEq(v.recipient.balance, 1 + v.amount);

        emit log_named_uint(string.concat(name, " evidence bytes"), evidence.length);
        emit log_named_uint(string.concat(name, " deposit"), deposited);
        emit log_named_uint(string.concat(name, " return"), returned);
        emit log_named_uint(string.concat(name, " deposit and return"), deposited + returned);
        assertLe(deposited + returned, ceiling);
        return uint64(c);
    }

    function testImmediateReturn() external {
        _measure("root", _evidence("root"), 780_000);
    }

    /// @dev The wallet asks for the proofs of the mint and of the return together, so both have the same certificate.
    function testImmediateReturnWithOneCertificate() external {
        _measure("root", this.oneCertificate(_evidence("root")), 740_000);
    }

    /// @dev The closing payment of a full 64-payment segment pays and seals within the policy gas ceiling.
    function testImmediateReturnAtClosingSegment() external {
        uint64 beforeSegment = _measureAt("root", _evidence("root"), GAS_LIMIT, 63);
        (, uint64 segment, uint16 population,,,) = NativeBridgeVault11(payable(VAULT)).state();
        assertEq(segment, beforeSegment + 1, "segment");
        assertEq(population, 0, "population");
    }

    function testReturnAfterOneSplit() external {
        _measure("one-split", _evidence("one-split"), 1_930_000);
    }

    function testReturnAfterTransfers() external {
        _measure("transfers", _evidence("transfers"), 2_700_000);
    }

    /// @dev Only a wallet that comes back later, when the deposit's certificate is too old, needs the path.
    function testLateReturnByPath() external {
        _installRegistry();
        bytes memory evidence = _evidence("root");
        (bytes memory witness,) = _depositWitness(evidence);
        _measure("root", _withAllocation(evidence, witness), 740_000);
    }
}
