// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

// All loops are bounded by the committee limit.
// forge-lint: disable-start(calls-loop, unsafe-typecast)
import {VRShared} from "./VRShared.sol";
import {VRLayout} from "./VRLayout.sol";
import {VRChanges} from "./VRChanges.sol";
import {Quality, QualityResult} from "./Quality.sol";
import {QualityRoster} from "./QualityRoster.sol";
import {PolicySpec, Seat, Mode} from "../p85/quality/QualityTypes.sol";
import {Limits} from "../p85/quality/Limits.sol";

/// @notice The check of every proposed roster and of a new minimum bond. Reached only from the queue facet, which pins this contract.
contract QualityLimitsFacet is VRShared {
    /// @notice Whether at most a quarter of the sitting members are below this minimum bond, and as many as the smallest permitted
    /// committee hold it.
    function enoughHold(uint128 minimum) external view returns (bool) {
        Seat[] memory seats = QualityRoster.seats();
        uint256 below = 0;
        for (uint256 i = 0; i < seats.length; ++i) {
            if (seats[i].principal < minimum) ++below;
        }
        return VRChanges.minimumHeld(seats.length, below, Quality.state().spec.minSeats);
    }

    // A recovered committee can carry genesis exposure references. Custody
    // verifies the fresh reservation independently of membership equality.
    function _unchanged(Seat[] memory old, QualityResult calldata r) private pure returns (bool) {
        if (
            r.mode != uint8(Mode.Routine) || old.length != r.primary.length
                || old.length != r.departures.length
        ) return false;
        for (uint256 i = 0; i < old.length; ++i) {
            if (r.departures[i] != 0) return false;
            Seat memory a = old[i];
            Seat calldata b = r.primary[i];
            // Compare all static fields except the fresh exposure digest.
            bool same;
            assembly ("memory-safe") {
                let tmp := mload(0x40)
                calldatacopy(tmp, b, 288)
                same := and(
                    eq(keccak256(a, 288), keccak256(tmp, 288)),
                    eq(mload(add(a, 320)), calldataload(add(b, 320)))
                )
            }
            if (!same) return false;
        }
        return true;
    }

    function checkLimits(QualityResult calldata r) external view returns (bool) {
        Seat[] memory old = QualityRoster.seats();
        PolicySpec memory p = r.policy;
        VRLayout.VRStorage storage v = VRLayout.load();
        if (
            r.authority == 2 && v.outputs[r.resultId].native
                && v.outputChanges[r.resultId].length != 0
                && (old.length < p.minSeats || old.length > p.maxSeats) && _unchanged(old, r)
        ) {
            // The committed policy remains unchanged. Only the local range
            // predicate admits O, after binding real scheduled work.
            p.minSeats = p.maxSeats = uint8(old.length);
        }
        return Limits.checkProven(
            p,
            old,
            r.primary,
            r.recovery,
            r.classes,
            Mode(r.mode),
            r.departures,
            r.authority == 1,
            r.doubleSigned,
            r.excluded
        );
    }
}
// forge-lint: disable-end(calls-loop, unsafe-typecast)
