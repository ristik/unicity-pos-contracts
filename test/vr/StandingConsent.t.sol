// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Test} from "forge-std/Test.sol";
import {StandingConsent} from "../../src/vr/StandingConsent.sol";
import {VRLayout} from "../../src/vr/VRLayout.sol";
import {VRShared} from "../../src/vr/VRShared.sol";
import {VRStandingFacet} from "../../src/vr/VRStandingFacet.sol";
import {Registration} from "../../src/vr/VRTypes.sol";

contract StandingRegistryHarness {
    address private immutable facet = address(new VRStandingFacet());

    function seed(StandingConsent.Deployment calldata d, uint64 identityCount) external {
        VRLayout.VRStorage storage $ = VRLayout.load();
        $.standing = d;
        $.counters.identityCount = identityCount;
    }

    function currentBinding(uint64 id) external view returns (bytes32) {
        return VRLayout.load().identities[id].currentRef;
    }

    fallback() external {
        address f = facet;
        (bool success, bytes memory result) = f.delegatecall(msg.data);
        assembly ("memory-safe") {
            if iszero(success) { revert(add(result, 0x20), mload(result)) }
            return(add(result, 0x20), mload(result))
        }
    }
}

contract StandingConsentTest is Test {
    function test_sharedStandingConsentVectors() public view {
        string memory json =
            vm.readFile(string.concat(vm.projectRoot(), "/test/vr/fixtures/encoding.json"));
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

    function test_registerRotateResumeAndRefuseReplay() public {
        string memory json =
            vm.readFile(string.concat(vm.projectRoot(), "/test/vr/fixtures/encoding.json"));
        string[] memory ops = abi.decode(vm.parseJson(json, ".vectors[*].op"), (string[]));
        VRStandingFacet registry;
        for (uint256 i = 0; i < ops.length; ++i) {
            if (keccak256(bytes(ops[i])) != keccak256("digest.standingConsent")) continue;
            string memory key = string.concat(".vectors[", vm.toString(i), "]");
            (
                StandingConsent.Deployment memory d,
                StandingConsent.Offer memory o,
                Registration memory r,
                StandingConsent.Proofs memory p
            ) = _read(json, string.concat(key, ".input"), string.concat(key, ".expect"));
            if (o.action == StandingConsent.ENROLL) {
                StandingRegistryHarness harness = new StandingRegistryHarness();
                vm.etch(d.registry, address(harness).code);
                StandingRegistryHarness(d.registry).seed(d, o.id - 1);
                registry = VRStandingFacet(d.registry);
                vm.startPrank(o.owner);
                assertEq(registry.allocateStandingId(0), o.id);
                assertEq(registry.allocateStandingId(0), o.id);
                vm.stopPrank();
                assertEq(StandingRegistryHarness(d.registry).currentBinding(o.id), bytes32(0));
                vm.prank(address(0xBEEF));
                assertEq(registry.allocateStandingId(0), o.id + 1);
            }
            vm.startPrank(o.owner);
            registry.offerStandingBinding(o.id, o.custodyGeneration, r, p);
            vm.expectRevert(abi.encodeWithSelector(VRShared.RegistrationRefused.selector, uint8(5)));
            registry.offerStandingBinding(o.id, o.custodyGeneration, r, p);
            ++r.nonce;
            vm.expectRevert(abi.encodeWithSelector(VRShared.RegistrationRefused.selector, uint8(7)));
            registry.offerStandingBinding(o.id, o.custodyGeneration, r, p);
            vm.stopPrank();
            VRLayout.ConsentState memory state = registry.standingState(o.id);
            assertEq(state.version, o.version);
            assertEq(state.nonce, o.nonce + 1);
            assertEq(registry.standingOffer(o.id, o.version).custodyGeneration, o.custodyGeneration);
            if (o.action == StandingConsent.RESUME) {
                vm.prank(o.owner);
                registry.pauseStandingBinding(o.id, o.version, "");
                state = registry.standingState(o.id);
                assertEq(state.firstEligible, o.version + 1);
                assertEq(state.nonce, o.nonce + 2);
                assertEq(state.staged, 0);
                assertNotEq(registry.standingOffer(o.id, o.version).digest, bytes32(0));
            }
        }
    }

    function _read(string memory json, string memory input, string memory expected)
        private
        pure
        returns (
            StandingConsent.Deployment memory d,
            StandingConsent.Offer memory o,
            Registration memory r,
            StandingConsent.Proofs memory p
        )
    {
        d.rootNetwork = uint64(vm.parseJsonUint(json, string.concat(input, ".rootNetwork")));
        d.rootGenesis = vm.parseJsonBytes32(json, string.concat(input, ".rootGenesis"));
        d.network = vm.parseJsonBytes32(json, string.concat(input, ".network"));
        d.chainId = uint256(vm.parseJsonBytes32(json, string.concat(input, ".chainId")));
        d.registry = vm.parseJsonAddress(json, string.concat(input, ".registry"));
        d.custody = vm.parseJsonAddress(json, string.concat(input, ".custody"));
        d.election = vm.parseJsonAddress(json, string.concat(input, ".election"));
        o.owner = vm.parseJsonAddress(json, string.concat(input, ".owner"));
        o.id = uint64(vm.parseJsonUint(json, string.concat(input, ".id")));
        o.custodyGeneration =
            uint64(vm.parseJsonUint(json, string.concat(input, ".custodyGeneration")));
        o.version = uint64(vm.parseJsonUint(json, string.concat(input, ".version")));
        o.nonce = uint64(vm.parseJsonUint(json, string.concat(input, ".actionNonce")));
        o.action = uint8(vm.parseJsonUint(json, string.concat(input, ".action")));
        r.rootNodeID = vm.parseJsonString(json, string.concat(input, ".rootNodeId"));
        r.rootKey = vm.parseJsonBytes(json, string.concat(input, ".rootKey"));
        r.evmNodeID = vm.parseJsonString(json, string.concat(input, ".evmNodeId"));
        r.evmKey = vm.parseJsonBytes(json, string.concat(input, ".evmKey"));
        r.payee = vm.parseJsonAddress(json, string.concat(input, ".payee"));
        r.nonce = o.nonce;
        p.root = vm.parseJsonBytes(json, string.concat(expected, ".root"));
        p.evm = vm.parseJsonBytes(json, string.concat(expected, ".evm"));
        p.rootTransport = vm.parseJsonBytes(json, string.concat(expected, ".rootTransport"));
        p.evmTransport = vm.parseJsonBytes(json, string.concat(expected, ".evmTransport"));
    }

    function _check(string memory json, string memory input, string memory expected) private view {
        (
            StandingConsent.Deployment memory d,
            StandingConsent.Offer memory o,
            Registration memory r,
            StandingConsent.Proofs memory p
        ) = _read(json, input, expected);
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
