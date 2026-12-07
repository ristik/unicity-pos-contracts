// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {PosBase} from "./PosBase.sol";
import {NodeIdText} from "../NodeIdText.sol";
import {StandingConsent} from "../../../src/vr/StandingConsent.sol";
import {VRStandingFacet} from "../../../src/vr/VRStandingFacet.sol";
import {ValidatorRegistry} from "../../../src/vr/ValidatorRegistry.sol";
import {VRLayout} from "../../../src/vr/VRLayout.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {OutputView, Registration} from "../../../src/vr/VRTypes.sol";
import {ElectionStorage} from "../../../src/p85/ElectionPolicy.sol";

contract PosStandingTest is PosBase {
    function _genesisPeers(uint256 i, bool root) private pure returns (string memory) {
        if (root) {
            string[4] memory rootPeers = [
                "16Uiu2HAkytCBrBwZV1qAN6W62mrEvmXmFykkqdDUdZmboyuqxWjf",
                "16Uiu2HAkwfYpSnrKPxGaL9mXuiAJkXK3zCvLL1BWzbpGg3u6zweS",
                "16Uiu2HAm3Q1sD7vA4roucBzvFfUEEL7RbLnD1AUZSNoBQFF2pQrw",
                "16Uiu2HAm8RGxSTAvdAyLSco3o8cNXBxiY6858PJGmFQhn8tikxsN"
            ];
            return rootPeers[i];
        }
        string[4] memory evmPeers = [
            "16Uiu2HAmA8SWDDdGsLAYjDE9LnQrf5q4qcP1seoqeh3PgkhHCrKf",
            "16Uiu2HAm8yRC8yfrysqacwzSLwYmNPk9wsgqMnFjCiDwF9zecKyL",
            "16Uiu2HAmFP1ChrqMHXRHMPRdmkEwURE7CAgFFw9PoaudGnhFCJXG",
            "16Uiu2HAm5qvjVVmk5251HqkNwW7MV5rKPvEoCbsnSGwCkPViJPUY"
        ];
        return evmPeers[i];
    }

    function nodeWord(string memory prefix, uint256 i) internal pure override returns (bytes32) {
        return keccak256(bytes(_genesisPeers(i, keccak256(bytes(prefix)) == keccak256("root-"))));
    }

    function _domain() private view returns (StandingConsent.Deployment memory) {
        return StandingConsent.Deployment(
            _rootNetwork(), _rootGenesis(), NETWORK, block.chainid, VR_ADDR, address(custody), address(election)
        );
    }

    function _vrGenesis() internal override returns (ValidatorRegistry.Genesis memory g) {
        g = super._vrGenesis();
        g.standingFacet = address(new VRStandingFacet());
        g.rootNetwork = _rootNetwork();
        g.rootGenesis = _rootGenesis();
        g.custody = address(custody);
        g.election = address(election);
        for (uint256 i = 0; i < g.identities.length; ++i) {
            ValidatorRegistry.GenesisIdentity memory identity = g.identities[i];
            identity.binding.rootNodeID = _genesisPeers(i, true);
            identity.binding.evmNodeID = _genesisPeers(i, false);
            StandingConsent.Offer memory offer = StandingConsent.Offer(
                identity.owner, gid(i), 1, 1, 0, StandingConsent.ENROLL
            );
            bytes32 message = StandingConsent.digest(_domain(), offer, identity.binding);
            identity.standingOwnerProof = sign(ownerPk(i), message);
            identity.standingProofs.root = sign(rootPk(i), message);
            identity.standingProofs.evm = sign(evmPk(i), message);
            g.identities[i] = identity;
        }
    }

    function test_electionPublishesInOneStepWithNoParticipantMessages() public {
        bytes32 rid = _electFromStake();
        OutputView memory out = vr.output(rid);
        assertEq(out.state, VRC.OUT_PUBLISHED);
        assertEq(out.members.length, 4);
        ElectionStorage.Publication memory p = election.publication(rid);
        assertTrue(p.published);
        assertEq(p.popCount, 0);
        assertNotEq(p.primaryHash, bytes32(0));
        bytes32 rosterSlot = keccak256(abi.encode(rid, uint256(VRC.NAMESPACE) + 61));
        assertEq(p.popSetDigest, vm.load(VR_ADDR, rosterSlot));

        vm.prank(vm.addr(ownerPk(3)));
        custody.requestRetirement(gid(3));
        assertFalse(election.reconcileCandidate(rid), "later retirement keeps reserved lot coverage");
        assertEq(vr.output(rid).state, VRC.OUT_PUBLISHED);
        VRLayout.ConsentState memory state = VRStandingFacet(VR_ADDR).standingState(gid(3));
        assertEq(state.firstEligible, 2);
    }

    function test_unequalWeightsArePublishedWithoutParticipantMessages() public {
        bondFor(gid(0), 100 * UCT);
        bytes32 rid = _electFromStake();
        OutputView memory out = vr.output(rid);
        assertEq(out.state, VRC.OUT_PUBLISHED);
        assertEq(out.members.length, 4);
        assertGt(out.members[0].rawWeight, out.members[1].rawWeight);
        assertEq(election.publication(rid).popCount, 0);
    }

    function test_custodyRegistrationUsesTheIdsAllocatedInVR() public {
        uint256 ownerA = 0x7842;
        uint256 ownerB = 0x8953;
        (uint64 a, bytes memory rootA) = _allocateAndOffer(ownerA, 0x1234, 0x4321);
        (uint64 b, bytes memory rootB) = _allocateAndOffer(ownerB, 0x5678, 0x9876);
        assertLt(a, b);
        vm.prank(vm.addr(ownerB));
        custody.registerStanding(b, rootB, vm.addr(ownerB));
        vm.prank(vm.addr(ownerA));
        custody.registerStanding(a, rootA, vm.addr(ownerA));
        (address custodyA,,,,,,,,) = custody.positions(a);
        (address custodyB,,,,,,,,) = custody.positions(b);
        assertEq(custodyA, vm.addr(ownerA));
        assertEq(custodyB, vm.addr(ownerB));
    }

    function _allocateAndOffer(uint256 ownerKey, uint256 rootKey, uint256 evmKey)
        private
        returns (uint64 id, bytes memory root)
    {
        VRStandingFacet standing = VRStandingFacet(VR_ADDR);
        address owner = vm.addr(ownerKey);
        root = compressed(rootKey);
        bytes memory evm = compressed(evmKey);
        Registration memory r = Registration(
            NodeIdText.encode(abi.encodePacked(hex"002508021221", root)),
            root,
            NodeIdText.encode(abi.encodePacked(hex"002508021221", evm)),
            evm,
            owner,
            0
        );
        vm.startPrank(owner);
        id = standing.allocateStandingId(0);
        StandingConsent.Offer memory offer = StandingConsent.Offer(owner, id, 1, 1, 0, StandingConsent.ENROLL);
        bytes32 message = StandingConsent.digest(_domain(), offer, r);
        StandingConsent.Proofs memory proofs;
        proofs.root = sign(rootKey, message);
        proofs.evm = sign(evmKey, message);
        standing.offerStandingBinding(id, 1, r, proofs);
        vm.stopPrank();
    }
}
