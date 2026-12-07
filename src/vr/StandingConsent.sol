// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {KeyLib} from "../p85/KeyLib.sol";
import {NodeId} from "./NodeId.sol";
import {Registration} from "./VRTypes.sol";

/// @dev Standing service consent signs the precise binding and its enrollment or replacement context.
library StandingConsent {
    bytes32 internal constant DOMAIN = keccak256("UNICITY_VALIDATOR_STANDING_SERVICE_V1");
    bytes32 internal constant ROSTER_DOMAIN = keccak256("UNICITY_STANDING_ROSTER_V1");

    uint8 internal constant ENROLL = 1;
    uint8 internal constant REPLACE = 2;
    uint8 internal constant RESUME = 3;
    uint8 internal constant PAUSE = 4;

    struct Deployment {
        uint64 rootNetwork;
        bytes32 rootGenesis;
        bytes32 network;
        uint256 chainId;
        address registry;
        address custody;
        address election;
    }

    struct Offer {
        address owner;
        uint64 id;
        uint64 custodyGeneration;
        uint64 version;
        uint64 nonce;
        uint8 action;
    }

    struct Proofs {
        bytes root;
        bytes evm;
        bytes rootTransport;
        bytes evmTransport;
    }

    function digest(Deployment memory d, Offer memory o, Registration memory r)
        internal
        pure
        returns (bytes32)
    {
        // All tuple fields are ABI words. These two static tuples encode identically to their fields in sequence.
        return keccak256(
            abi.encode(
                DOMAIN,
                d,
                o,
                keccak256(bytes(r.rootNodeID)),
                keccak256(r.rootKey),
                keccak256(bytes(r.evmNodeID)),
                keccak256(r.evmKey),
                r.payee
            )
        );
    }

    function verify(bytes32 message, Registration memory r, Proofs memory p)
        internal
        view
        returns (bool)
    {
        bytes memory rootTransport = NodeId.compressedKey(r.rootNodeID);
        bytes memory evmTransport = NodeId.compressedKey(r.evmNodeID);
        if (rootTransport.length == 0 || evmTransport.length == 0) return false;
        bytes32 root = keccak256(r.rootKey);
        bytes32 evm = keccak256(r.evmKey);
        bytes32 rootPeer = keccak256(rootTransport);
        bytes32 evmPeer = keccak256(evmTransport);
        if (root == evm || rootPeer == evmPeer || root == evmPeer || evm == rootPeer) return false;
        return KeyLib.verify(r.rootKey, message, p.root) && KeyLib.verify(r.evmKey, message, p.evm)
            && (root == rootPeer || KeyLib.verify(rootTransport, message, p.rootTransport))
            && (evm == evmPeer || KeyLib.verify(evmTransport, message, p.evmTransport));
    }
}
