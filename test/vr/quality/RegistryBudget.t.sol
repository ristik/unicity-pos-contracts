// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import {R2} from "./Round2.t.sol";
import {Registration} from "../../../src/vr/VRTypes.sol";
import {NodeIdText} from "../NodeIdText.sol";
import {VRC} from "../../../src/vr/VRConstants.sol";
import {DelegationRequest, Delegation} from "../../../src/p85/P85Types.sol";
import {QualityEvidence} from "../../../src/p85/quality/QualityTypes.sol";

abstract contract BindingSetup is R2 {
    /// @dev Genesis identity `i`'s binding with a fresh EVM node id and key; the root node, root key and payee stay.
    function _rotatedEvm(uint256 i, uint256 newEvmPk) internal returns (Registration memory r) {
        string memory letter = string(abi.encodePacked(bytes1(uint8(97 + i))));
        r = Registration({
            rootNodeID: NodeIdText.peerId(string.concat("root-", letter)),
            rootKey: _rootKey(i),
            evmNodeID: NodeIdText.peerId(string.concat("evm-", letter, "-", vm.toString(newEvmPk))),
            evmKey: compressed(newEvmPk),
            payee: vm.addr(payeePk(i)),
            nonce: 0
        });
    }

    /// @dev `admitDelegation` of `r`'s words at custody's current generation, signed by the owner and the new EVM key.
    function _admitWords(uint64 id, uint256 ownerKey, uint256 evmKey, Registration memory r)
        internal
    {
        (,,,, uint64 g, uint64 roleNonce,,,) = custody.positions(id);
        (,, uint64 nonce) = election.delegation(id, g);
        DelegationRequest memory dr;
        dr.id = id;
        dr.generation = g;
        dr.binding = Delegation({
            rootNodeID: keccak256(bytes(r.rootNodeID)),
            rootKey: r.rootKey,
            evmNodeID: keccak256(bytes(r.evmNodeID)),
            evmKey: r.evmKey,
            operatorPayee: r.payee
        });
        dr.roleNonce = roleNonce;
        dr.delegationNonce = nonce;
        dr.expiry = type(uint64).max;
        bytes32 dd = election.delegationDigest(dr);
        election.admitDelegation(dr, sign(ownerKey, dd), sign(evmKey, dd));
    }

    /// @dev `VR.proposeBinding` of the same words, both keys proving possession.
    function _stageWords(
        uint64 id,
        uint256 ownerKey,
        uint256 rootKey,
        uint256 evmKey,
        Registration memory r
    ) internal {
        r.nonce = vr.identity(id).bindingNonce;
        address owner = vm.addr(ownerKey);
        bytes32 d = keccak256(
            abi.encode(
                VRC.BINDING_DOMAIN,
                NETWORK,
                block.chainid,
                VR_ADDR,
                owner,
                uint256(id),
                keccak256(bytes(r.rootNodeID)),
                keccak256(r.rootKey),
                keccak256(bytes(r.evmNodeID)),
                keccak256(r.evmKey),
                r.payee,
                uint256(r.nonce)
            )
        );
        vm.prank(owner);
        vr.proposeBinding(id, r, sign(rootKey, d), sign(evmKey, d));
    }
}

contract RegistryBudgetTest is BindingSetup {
    constructor() {
        genesisSize = 16;
    }

    function _initialBond(uint256 i) internal pure override returns (uint256) {
        return i < 3 ? 200 * UCT : 100 * UCT;
    }

    function test_coldAllKeys() public {
        for (uint64 i; i < 16; ++i) {
            uint256 pk = 0x9101 + i;
            Registration memory r = _rotatedEvm(i, pk);
            _admitWords(i + 1, ownerPk(i), pk, r);
            _stageWords(i + 1, ownerPk(i), rootPk(i), pk, r);
        }
        for (uint64 i = 1; i <= 4; ++i) {
            _bids(1, 100 * UCT * i);
            vm.prank(MULTISIG);
            vr.queue(VRC.K_FORCE_REMOVE, abi.encode(i + 4));
        }
        _advance(VRC.DELAY_ROUNDS, VRC.DELAY_SECONDS);
        for (uint64 i = 1; i <= 4; ++i) {
            vr.execute(i);
        }
        _advance(600, 1200);
        for (uint64 i = 1; i <= 3; ++i) {
            _exclude(i);
        }
        QualityEvidence memory e = sample(gate());
        _coolAll();
        for (uint256 i; i < 4; ++i) {
            vm.cool(qualityFacets[i]);
        }
        uint256 before = gasleft();
        uint8 result = consume(e);
        emit log_named_uint("evidence gas", before - gasleft());
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(result, VRC.ELECT_RESERVED);
    }
}
