// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

interface IVRStanding {
    function standingEnabled() external view returns (bool);
    function liveStandingConsent(
        uint64 id,
        uint64 custodyGeneration,
        bytes32 bindingRef,
        bool staged
    ) external view returns (uint64 version, bytes32 digest);
    function admitsCustody(uint64 id, address owner, bytes32 rootKeyHash)
        external
        view
        returns (bool);
    function cancelStandingLifetime(uint64 id) external;
    function transferStandingOwner(uint64 id, address currentOwner, address newOwner) external;
}

library VRStandingView {
    function enabled(address registry) internal view returns (bool) {
        if (registry == address(0)) return false;
        (bool ok, bytes memory result) =
            registry.staticcall(abi.encodeCall(IVRStanding.standingEnabled, ()));
        return ok && result.length == 32 && abi.decode(result, (bool));
    }
}
