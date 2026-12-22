// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {VRLayout} from "./VRLayout.sol";
import {Quality} from "./Quality.sol";
import {Seat} from "../p85/quality/QualityTypes.sol";
import {IStakeCustody} from "../p85/IP85.sol";

// forge-lint: disable-start(calls-loop, unsafe-typecast)
library QualityRoster {
    struct Lot {
        uint256 lotId;
        uint256 remaining;
    }

    function lots(IStakeCustody c, uint64 id, uint64 generation)
        internal
        view
        returns (uint256 principal, bytes32 hash, uint256[] memory ids)
    {
        ids = c.generationLots(id, generation);
        Lot[] memory live = new Lot[](ids.length);
        uint256 n = 0;
        for (uint256 i = 0; i < ids.length; ++i) {
            // forge-lint: disable-next-line(unused-return)
            (,,, uint128 remaining,, uint8 category,,,,,,,) = c.lots(ids[i]);
            if (category == 4) continue;
            principal += remaining;
            live[n] = Lot(ids[i], remaining);
            ids[n++] = ids[i];
        }
        assembly ("memory-safe") {
            mstore(ids, n)
            mstore(live, n)
        }
        if (n != 0) hash = keccak256(abi.encode(keccak256("unicity.vr.lots.v1"), live));
    }

    function stake(IStakeCustody c, uint64 id, uint64 generation)
        internal
        view
        returns (uint256 principal)
    {
        (principal,,) = lots(c, id, generation);
    }

    function seats() internal view returns (Seat[] memory roster) {
        VRLayout.VRStorage storage v = VRLayout.load();
        roster = new Seat[](v.committee.length);
        for (uint256 i = 0; i < roster.length; ++i) {
            VRLayout.Seat storage a = v.committee[i];
            VRLayout.BindingRecord storage b = v.bindings[a.bindingRef];
            roster[i] = Seat(
                a.id,
                a.generation,
                a.weight,
                a.rawWeight,
                b.rootNodeWord,
                b.rootKeyHash,
                b.evmNodeWord,
                b.evmKeyHash,
                b.payee,
                a.exposureDigest,
                Quality.state().principal[a.id]
            );
        }
    }

    function _blob(bytes memory value, bytes32 hash) private pure returns (bytes memory) {
        require(value.length > 0 && value.length <= 128 && keccak256(value) == hash);
        if (value.length < 24) return abi.encodePacked(uint8(64 + value.length), value);
        return abi.encodePacked(hex"58", uint8(value.length), value);
    }

    function _weight(uint64 w) private pure returns (bytes memory) {
        require(w != 0 && w <= 65536);
        if (w < 24) return abi.encodePacked(uint8(w));
        if (w < 256) return abi.encodePacked(hex"18", uint8(w));
        if (w < 65536) return abi.encodePacked(hex"19", uint16(w));
        return hex"1a00010000";
    }

    /// @dev Canonical CBOR uses the actual peer IDs and compressed keys, in staking ID order.
    function digest() internal view returns (bytes32) {
        VRLayout.VRStorage storage v = VRLayout.load();
        bytes memory data = abi.encodePacked(uint8(128 + v.committee.length));
        uint256 total = 0;
        for (uint256 i = 0; i < v.committee.length; ++i) {
            VRLayout.Seat storage a = v.committee[i];
            VRLayout.BindingRecord storage b = v.bindings[a.bindingRef];
            require(b.rootKey.length == 33 && b.evmKey.length == 33);
            total += a.weight;
            data = bytes.concat(
                data,
                hex"865820",
                bytes32(uint256(a.id)),
                _blob(bytes(b.rootNodeID), b.rootNodeWord),
                _blob(b.rootKey, b.rootKeyHash),
                _blob(bytes(b.evmNodeID), b.evmNodeWord),
                _blob(b.evmKey, b.evmKeyHash),
                _weight(a.weight)
            );
        }
        require(total <= 65536);
        return sha256(data);
    }
}
// forge-lint: disable-end(calls-loop, unsafe-typecast)
