// SPDX-License-Identifier: MIT
pragma solidity 0.8.37;

import {FreshHarness} from "./FreshHarness.sol";

/// @notice The shared cases for certificates of the current and the previous epoch and for receipts by block-hash path
///         (bft-core docs/design/nb2-fresh-seals-block-history.md, sections 2 and 4).
contract FreshVectorsTest is FreshHarness {
    /// @dev Each evidence goes to the ordinary verifier, and whole to `run` in one packet or as many as the case has.
    function testLineage() external {
        assertEq(_cases("lineage", _lineage), 47);
    }

    function _lineage(bytes memory raw, Head memory h, uint256 pos) private {
        bytes memory evidence;
        bytes memory verdict;
        bytes memory input;
        bytes memory topics;
        bytes memory data;
        (evidence, pos) = _field(raw, pos);
        (verdict, pos) = _field(raw, pos);
        (input, pos) = _field(raw, pos);
        (topics, pos) = _field(raw, pos);
        (data, pos) = _field(raw, pos);
        assertEq(pos, raw.length);
        (bool ok, bytes memory out) = h.erc20
            ? address(erc20Ordinary)
                .staticcall(
                    abi.encodeCall(erc20Ordinary.verifyReturn, (erc20Context.gamma, evidence))
                )
            : address(ordinary)
                .staticcall(abi.encodeCall(ordinary.verifyReturn, (nativeContext.gamma, evidence)));
        bool refused = bytes(h.refusal).length != 0;
        assertEq(ok, !refused, h.id);
        assertEq(out, refused ? _error(h) : verdict, h.id);
        _outcome(h, input, topics, data);
    }

    /// @dev Session steps, single packets and gap steps, each on the state of its own block.
    function testRecoveryCalls() external {
        assertEq(_cases("calls", _call), 67);
    }

    function _call(bytes memory raw, Head memory h, uint256 pos) private {
        bytes memory input;
        bytes memory topics;
        bytes memory data;
        (input, pos) = _field(raw, pos);
        (topics, pos) = _field(raw, pos);
        (data, pos) = _field(raw, pos);
        assertEq(pos, raw.length);
        _outcome(h, input, topics, data);
    }
}
