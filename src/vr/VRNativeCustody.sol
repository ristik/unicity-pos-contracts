// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {Member} from "./VRTypes.sol";

interface IVRNativeCustody {
    function reserveNative(bytes32 result, uint64 attempt, Member[] calldata members)
        external
        returns (bytes32[] memory lotDigests);
    function applyRootRecords(uint32 maxRecords) external;
    function recordCursor() external view returns (uint64);
}

library VRNativeCustody {
    bytes32 internal constant NAMESPACE = keccak256("unicity.p85.native-reservation.v1");
    bytes32 internal constant ASSIGNMENT_DOMAIN = keccak256("unicity.p85.primary-assignment");

    function slot(bytes32 result) internal pure returns (bytes32) {
        return keccak256(abi.encode(result, NAMESPACE));
    }

    function commitment(bytes32 result, bytes32 assignment, bytes32 incumbent, bytes32 members)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(result, assignment, incumbent, members));
    }
}
