// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {NodeIdText} from "./NodeIdText.sol";
import {VRBase} from "./VRBase.sol";
import {NodeId} from "../../src/vr/NodeId.sol";
import {VRShared} from "../../src/vr/VRShared.sol";
import {VRC} from "../../src/vr/VRConstants.sol";
import {Registration, IdentityView} from "../../src/vr/VRTypes.sol";

/// @notice VR stores only node IDs that every root and shard node can install: canonical peer IDs (the texts come from go-libp2p), each
/// of one validator in one role. Otherwise one validator's binding makes the roots refuse every committee that contains it.
contract VRNodeIdTest is VRBase {
    address internal constant ALICE = address(0xA11CE);

    function setUp() public {
        _setUpVR(5, 1, 5, 16);
    }

    function test_peerIdsOfSecp256k1Keys() public pure {
        assertTrue(NodeId.valid("16Uiu2HAmJA5YimrqVkzGRt7oLPzzaFTUQfU1GoGoaWCucQqhpLgv"));
        assertTrue(NodeId.valid("16Uiu2HAkwYXk5sSdmUgDjQysk68XVFXj6tRTAt5VMAPfK1ctxoNQ"));
        assertTrue(NodeId.valid("16Uiu2HAmEkEEXAbhdmDpNxDcuJGgGsvD67igxrxYsQbJFFN8KaKi"));
        assertTrue(NodeId.valid("16Uiu2HAkuu73o5uUd4euEixc7rfcx7ZvRwxcEGyF47xNKpAdwjJv"));
    }

    function _invalid() internal pure returns (string[12] memory) {
        return [
            "n1",
            "root-2",
            // another key type, another encoding of a valid peer ID, a wrong key prefix, a wrong key type
            "12D3KooWMReTsi2XEpteRUyPSbZ8xaATRih87DjndXveRm9CWVjY",
            "bafzaajiiaijcca36aktyk5aguraqbl6cde2hzya6jtqwjqpswson5xtmuuxwnekikq",
            "16Uiu2HAmWMjnnfQgDA8SNtXSaD2DLZAxvwFFih7S2Ds23f2AydoU",
            "16UitajdtjvVqQc1Qe369NRkXTAaqVtxeP2mMwV9dZ9KHnuwou1yQ",
            // a character outside the alphabet, one too few, one too many, two leading zeros, the largest value, the smallest value
            "16Uiu2HAmJA5YimrqVkzGRt7oLPzzaFTUQfU1GoGoaWCucQqhpLg0",
            "16Uiu2HAmJA5YimrqVkzGRt7oLPzzaFTUQfU1GoGoaWCucQqhpLg",
            "16Uiu2HAmJA5YimrqVkzGRt7oLPzzaFTUQfU1GoGoaWCucQqhpLgvv",
            "116Uiu2HAmJA5YimrqVkzGRt7oLPzzaFTUQfU1GoGoaWCucQqhpLg",
            "1zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "11111111111111111111111111111111111111111111111111111"
        ];
    }

    function test_otherTexts() public pure {
        string[12] memory bad = _invalid();
        for (uint256 i = 0; i < bad.length; ++i) {
            assertFalse(NodeId.valid(bad[i]), bad[i]);
        }
    }

    /// Every 33-byte compressed key has a valid text, and no other 39-byte value has one.
    function testFuzz_exactlyThePeerIdsOfCompressedKeys(uint48 head, bool real, bytes32 x)
        public
        pure
    {
        uint48 top = real ? uint48(0x250802122102) | (head & 1) : head;
        bool want = top == 0x250802122102 || top == 0x250802122103;
        assertEq(NodeId.valid(NodeIdText.encode(abi.encodePacked(bytes1(0), top, x))), want);
    }

    /// A valid text with one character replaced is either another valid peer ID or refused, never misread.
    function testFuzz_oneCharacter(bytes32 x, uint8 position, bytes1 c) public pure {
        bytes memory s = bytes(NodeIdText.encode(abi.encodePacked(hex"00250802122102", x)));
        s[position % s.length] = c;
        bytes memory a = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        uint256 v;
        uint256 top;
        bool inAlphabet = true;
        for (uint256 i = 1; i < s.length; ++i) {
            uint256 d = 58;
            for (uint256 j = 0; j < 58; ++j) {
                if (a[j] == s[i]) d = j;
            }
            if (d == 58) inAlphabet = false;
            // long multiplication in two limbs
            uint256 lo = (v & type(uint128).max) * 58 + d;
            uint256 hi = (v >> 128) * 58 + (lo >> 128);
            v = (hi << 128) | (lo & type(uint128).max);
            top = top * 58 + (hi >> 128);
        }
        bool want = inAlphabet && s[0] == "1" && (top == 0x250802122102 || top == 0x250802122103);
        assertEq(NodeId.valid(string(s)), want);
    }

    /// nodeId.text in bft-core's encoding.json: texts that go-libp2p writes and texts it doesn't, judged by bft-core's
    /// vrregistration.ValidNodeID. VR agrees on every one.
    function test_nodeIdVectors() public view {
        string memory json =
            vm.readFile(string.concat(vm.projectRoot(), "/test/vr/fixtures/encoding.json"));
        string[] memory ops = abi.decode(vm.parseJson(json, ".vectors[*].op"), (string[]));
        uint256 n;
        uint256 valid;
        for (uint256 i = 0; i < ops.length; ++i) {
            if (keccak256(bytes(ops[i])) != keccak256("nodeId.text")) continue;
            string memory p = string.concat(".vectors[", vm.toString(i), "]");
            string memory text = vm.parseJsonString(json, string.concat(p, ".input.text"));
            bool want = vm.parseJsonBool(json, string.concat(p, ".expect.valid"));
            assertEq(NodeId.valid(text), want, vm.parseJsonString(json, string.concat(p, ".name")));
            ++n;
            if (want) ++valid;
        }
        assertEq(n, 18, "nodeId.text vector count");
        assertEq(valid, 4, "valid nodeId.text vectors");
    }

    function _sign(Keys memory k, bytes32 domain, address who, uint64 id, Registration memory r)
        internal
        view
        returns (bytes memory, bytes memory)
    {
        bytes32 d = _regDigest(domain, who, id, r);
        return (_sig(k.rootPk, d), _sig(k.evmPk, d));
    }

    function _refusedRegister(Keys memory k, Registration memory r, uint8 code) internal {
        (bytes memory a, bytes memory b) = _sign(k, VRC.REGISTER_DOMAIN, ALICE, 0, r);
        vm.prank(ALICE);
        vm.expectRevert(abi.encodeWithSelector(VRShared.RegistrationRefused.selector, code));
        vr.register(r, a, b);
    }

    function _refusedBinding(uint64 id, Keys memory k, Registration memory r, uint8 code) internal {
        address who = vr.ownerOf(id);
        (bytes memory a, bytes memory b) = _sign(k, VRC.BINDING_DOMAIN, who, id, r);
        vm.prank(who);
        vm.expectRevert(abi.encodeWithSelector(VRShared.RegistrationRefused.selector, code));
        vr.proposeBinding(id, r, a, b);
    }

    /// Neither a joiner nor a seated validator stores a node ID that no node can install.
    function test_unusableNodeIdsAreRefused() public {
        string[12] memory bad = _invalid();
        Keys memory k = _freshKeys();
        for (uint256 i = 0; i < bad.length; ++i) {
            Registration memory r = _reg(k, "a", address(0xFEE1), 0);
            r.rootNodeID = bad[i];
            _refusedRegister(k, r, 1);
            _refusedBinding(2, k, r, 1);
            r = _reg(k, "a", address(0xFEE1), 0);
            r.evmNodeID = bad[i];
            _refusedRegister(k, r, 1);
            _refusedBinding(2, k, r, 1);
        }
        assertEq(vr.identity(2).stagedRef, bytes32(0));
    }

    /// A node ID belongs to one validator in one role, for good.
    function test_nodeIdsOfOthersAreRefused() public {
        Keys memory k = _freshKeys();
        string memory root3 = NodeIdText.peerId("root-3");
        string memory evm3 = NodeIdText.peerId("evm-3");
        string[2] memory taken = [root3, evm3];
        for (uint256 i = 0; i < 2; ++i) {
            Registration memory r = _reg(k, "a", address(0xFEE1), 0);
            r.rootNodeID = taken[i];
            _refusedRegister(k, r, 9);
            _refusedBinding(2, k, r, 9);
            r = _reg(k, "a", address(0xFEE1), 0);
            r.evmNodeID = taken[i];
            _refusedRegister(k, r, 9);
            _refusedBinding(2, k, r, 9);
        }
        // one node can't have both roles
        Registration memory same = _reg(k, "a", address(0xFEE1), 0);
        same.evmNodeID = same.rootNodeID;
        _refusedRegister(k, same, 9);
        // a refused registration claims nothing
        Registration memory ok = _reg(k, "a", address(0xFEE1), 0);
        (bytes memory a, bytes memory b) = _sign(k, VRC.REGISTER_DOMAIN, ALICE, 0, ok);
        vm.prank(ALICE);
        assertEq(vr.register(ok, a, b), 6);
    }

    /// A validator can rotate its keys and keep its nodes.
    function test_ownNodeIdsStayUsable() public {
        Keys memory k = _freshKeys();
        Registration memory r = _reg(k, "3", address(0xB003), 0);
        (bytes memory a, bytes memory b) = _sign(k, VRC.BINDING_DOMAIN, vr.ownerOf(3), 3, r);
        vm.prank(vr.ownerOf(3));
        vr.proposeBinding(3, r, a, b);
        IdentityView memory v = vr.identity(3);
        assertEq(v.staged.rootNodeID, NodeIdText.peerId("root-3"));
        assertEq(v.staged.rootKey, k.rootKey);
    }
}
