// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {StandingConsent} from "../../src/vr/StandingConsent.sol";
import {Registration} from "../../src/vr/VRTypes.sol";

contract StandingConsentTest is Test {
    function test_sharedStandingConsentVectors() public view {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), "/test/vr/fixtures/encoding.json"));
        string[] memory ops = abi.decode(vm.parseJson(json, ".vectors[*].op"), (string[]));
        uint256 n;
        for (uint256 i = 0; i < ops.length; ++i) {
            if (keccak256(bytes(ops[i])) != keccak256("digest.standingConsent")) continue;
            string memory key = string.concat(".vectors[", vm.toString(i), "]");
            _check(json, string.concat(key, ".input"), string.concat(key, ".expect"));
            ++n;
        }
        assertEq(n, 3);
    }

    function _check(string memory json, string memory input, string memory expected) private view {
        StandingConsent.Deployment memory d;
        d.rootNetwork = uint64(vm.parseJsonUint(json, string.concat(input, ".rootNetwork")));
        d.rootGenesis = vm.parseJsonBytes32(json, string.concat(input, ".rootGenesis"));
        d.network = vm.parseJsonBytes32(json, string.concat(input, ".network"));
        d.chainId = uint256(vm.parseJsonBytes32(json, string.concat(input, ".chainId")));
        d.registry = vm.parseJsonAddress(json, string.concat(input, ".registry"));
        d.custody = vm.parseJsonAddress(json, string.concat(input, ".custody"));
        d.election = vm.parseJsonAddress(json, string.concat(input, ".election"));
        StandingConsent.Offer memory o;
        o.owner = vm.parseJsonAddress(json, string.concat(input, ".owner"));
        o.id = uint64(vm.parseJsonUint(json, string.concat(input, ".id")));
        o.custodyGeneration = uint64(vm.parseJsonUint(json, string.concat(input, ".custodyGeneration")));
        o.version = uint64(vm.parseJsonUint(json, string.concat(input, ".version")));
        o.nonce = uint64(vm.parseJsonUint(json, string.concat(input, ".actionNonce")));
        o.action = uint8(vm.parseJsonUint(json, string.concat(input, ".action")));
        Registration memory r;
        r.rootNodeID = vm.parseJsonString(json, string.concat(input, ".rootNodeId"));
        r.rootKey = vm.parseJsonBytes(json, string.concat(input, ".rootKey"));
        r.evmNodeID = vm.parseJsonString(json, string.concat(input, ".evmNodeId"));
        r.evmKey = vm.parseJsonBytes(json, string.concat(input, ".evmKey"));
        r.payee = vm.parseJsonAddress(json, string.concat(input, ".payee"));
        StandingConsent.Proofs memory p;
        p.root = vm.parseJsonBytes(json, string.concat(expected, ".root"));
        p.evm = vm.parseJsonBytes(json, string.concat(expected, ".evm"));
        p.rootTransport = vm.parseJsonBytes(json, string.concat(expected, ".rootTransport"));
        p.evmTransport = vm.parseJsonBytes(json, string.concat(expected, ".evmTransport"));

        bytes32 digest = StandingConsent.digest(d, o, r);
        assertEq(digest, vm.parseJsonBytes32(json, string.concat(expected, ".digest")));
        assertTrue(StandingConsent.verify(digest, r, p));
        ++o.nonce;
        assertFalse(StandingConsent.verify(StandingConsent.digest(d, o, r), r, p));
        --o.nonce;
        ++o.version;
        assertFalse(StandingConsent.verify(StandingConsent.digest(d, o, r), r, p));
        p.rootTransport = "";
        assertFalse(StandingConsent.verify(digest, r, p));
    }
}
