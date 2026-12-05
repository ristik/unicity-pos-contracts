// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

/// @notice Node IDs for tests.
library NodeIdText {
    /// @dev A node ID for a name: the canonical peer ID of a secp256k1 key whose x coordinate is the name's hash.
    function peerId(string memory name) internal pure returns (string memory) {
        return encode(abi.encodePacked(hex"00250802122102", keccak256(bytes(name))));
    }

    function encode(bytes memory raw) internal pure returns (string memory) {
        bytes memory digits = new bytes(64);
        uint256 n;
        for (uint256 i = 0; i < raw.length; ++i) {
            uint256 carry = uint8(raw[i]);
            for (uint256 j = 0; j < n; ++j) {
                carry += uint256(uint8(digits[j])) << 8;
                digits[j] = bytes1(uint8(carry % 58));
                carry /= 58;
            }
            for (; carry > 0; carry /= 58) {
                digits[n++] = bytes1(uint8(carry % 58));
            }
        }
        uint256 zeros;
        while (zeros < raw.length && raw[zeros] == 0) ++zeros;
        bytes memory out = new bytes(zeros + n);
        for (uint256 i = 0; i < zeros; ++i) {
            out[i] = "1";
        }
        bytes memory alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        for (uint256 i = 0; i < n; ++i) {
            out[zeros + i] = alphabet[uint8(digits[n - 1 - i])];
        }
        return string(out);
    }
}
