// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {CappedMintToken} from "../../src/issuer/CappedMintToken.sol";
import {FixedSupplyToken} from "../../src/issuer/FixedSupplyToken.sol";

/// Deploys the issuer templates from the published artifact, so the tests run the bytes issuers deploy.
abstract contract IssuerDeployer is Test {
    string internal constant ARTIFACT = "artifacts/erc20-issuer-v1.json";

    function _deployFixed(string memory name, string memory symbol, address holder, uint256 supply)
        internal
        returns (FixedSupplyToken)
    {
        return FixedSupplyToken(
            _create(_initcode("FixedSupplyToken"), abi.encode(name, symbol, holder, supply))
        );
    }

    function _deployCapped(
        string memory name,
        string memory symbol,
        address holder,
        uint256 initialSupply,
        uint256 cap,
        address minter
    ) internal returns (CappedMintToken) {
        bytes memory args = abi.encode(name, symbol, holder, initialSupply, cap, minter);
        return CappedMintToken(_create(_initcode("CappedMintToken"), args));
    }

    function _initcode(string memory template) internal view returns (bytes memory) {
        return vm.parseJsonBytes(
            vm.readFile(ARTIFACT), string.concat(".templates.", template, ".initcode")
        );
    }

    function _runtimeHash(string memory template) internal view returns (bytes32) {
        return vm.parseJsonBytes32(
            vm.readFile(ARTIFACT), string.concat(".templates.", template, ".runtimeHash")
        );
    }

    function _create(bytes memory initcode, bytes memory args) internal returns (address token) {
        bytes memory code = bytes.concat(initcode, args);
        assembly ("memory-safe") {
            token := create(0, add(code, 32), mload(code))
            if iszero(token) {
                let p := mload(0x40)
                returndatacopy(p, 0, returndatasize())
                revert(p, returndatasize())
            }
        }
    }

    /// `length` bytes of "M".
    function _text(uint256 length) internal pure returns (string memory) {
        bytes memory s = new bytes(length);
        for (uint256 i; i < length; ++i) {
            s[i] = "M";
        }
        return string(s);
    }
}
