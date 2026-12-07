// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

/// @title NodeId
/// @notice The one text form of a node ID that the registry accepts: the canonical base58 peer ID of a secp256k1 network key. A peer ID
/// of such a key is 39 bytes, `00 25 08 02 12 21` and the 33-byte compressed key, and its text always has 53 characters. No node installs
/// a committee with a node ID that isn't a canonical peer ID, so VR doesn't store one.
library NodeId {
    uint256 private constant LENGTH = 53;
    uint256 private constant HALF = 26;
    uint256 private constant BASE_HALF = 58 ** 26;

    /// @dev The text is '1' (the zero byte) and 52 digits of value v. v >> 256 is `25 08 02 12 21` and the key's first byte (02 or 03).
    /// Base58 maps values without a leading zero digit one to one, so the text is canonical.
    function valid(string memory text) internal pure returns (bool) {
        (bool ok,,) = _decode(text);
        return ok;
    }

    /// @dev Returns the key embedded in a canonical peer ID, or empty bytes for an invalid ID.
    function compressedKey(string memory text) internal pure returns (bytes memory) {
        (bool ok, uint256 top, uint256 x) = _decode(text);
        if (!ok) return "";
        // forge-lint: disable-next-line(unsafe-typecast)
        return abi.encodePacked(uint8(top), bytes32(x)); // top is 0x250802122102 or ...03
    }

    function _decode(string memory text) private pure returns (bool, uint256 top, uint256 x) {
        bytes memory s = bytes(text);
        // forge-lint: disable-next-line(boolean-cst)
        if (s.length != LENGTH || s[0] != "1") return (false, 0, 0);
        (bool okHigh, uint256 high) = _digits(s, 1);
        (bool okLow, uint256 low) = _digits(s, 1 + HALF);
        // forge-lint: disable-next-line(boolean-cst)
        if (!okHigh || !okLow) return (false, 0, 0);
        unchecked {
            // the 512-bit value of high * 58^26 + low
            uint256 p = high * BASE_HALF;
            uint256 m = mulmod(high, BASE_HALF, type(uint256).max);
            top = m - p - (m < p ? 1 : 0);
            x = p + low;
            if (x < p) ++top;
        }
        return (top == 0x250802122102 || top == 0x250802122103, top, x);
    }

    /// @dev The value of 26 base58 digits (below 2^153).
    function _digits(bytes memory s, uint256 from) private pure returns (bool ok, uint256 v) {
        unchecked {
            for (uint256 i = from; i < from + HALF; ++i) {
                uint256 c = uint8(s[i]);
                if (c > 0x30 && c < 0x3a) c -= 0x31; // 1-9
                else if (c > 0x40 && c < 0x49) c -= 0x38; // A-H
                else if (c > 0x49 && c < 0x4f) c -= 0x39; // J-N
                else if (c > 0x4f && c < 0x5b) c -= 0x3a; // P-Z
                else if (c > 0x60 && c < 0x6c) c -= 0x40; // a-k
                else if (c > 0x6c && c < 0x7b) c -= 0x41; // m-z
                else return (ok, 0);
                v = v * 58 + c;
            }
        }
        ok = true;
    }
}
