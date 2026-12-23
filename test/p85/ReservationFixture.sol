// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {ElectionPolicy, ElectionStorage} from "../../src/p85/ElectionPolicy.sol";
import {IGovernance} from "../../src/p85/IP85.sol";
import {Test} from "forge-std/Test.sol";
import {P85Flow} from "./P85Flow.sol";

/// Standalone publication, accounting and recovery tests need an open reservation
/// without an installed registry or a host. Only test contracts construct this
/// implementation. There is no ranking or target-size rule here.
contract ReservationFixture is ElectionPolicy, Test {
    constructor(address factory) ElectionPolicy(factory) {}

    function reserveFixture(bytes32 origin, bytes calldata production) external returns (Outcome) {
        // This frame seeds the standalone reservation. Any external read or
        // subsequent call sees the actual policy implementation, including kInputs.
        vm.etch(address(this), production);
        require(registry == address(0));
        if (openResult != 0 || custody.recordCursor() != roots.recordCount()) {
            return Outcome.Disabled;
        }
        uint64 p = roots.progress();
        uint64 t = roots.ucTime();
        (uint256 dp, uint256 dt) = thresholds();
        if (p < dp || t < dt) return Outcome.NotDue;
        try IGovernance(address(policySource)).activateDue(p, t) {} catch {}
        bytes32 predecessor = custody.lastAckedAssignment();
        bytes32 digest = _snapshotSeed(origin, p, t, predecessor);
        Cand[] memory roster = new Cand[](_index.length);
        uint256 n = 0;
        for (uint256 i = 0; i < _index.length; ++i) {
            uint64 id = _index[i];
            (,,,, uint64 generation,,,, bool retiring) = custody.positions(id);
            if (retiring || evidence.excluded(id)) continue;
            Staged storage st = _staged[id][generation];
            if (st.bindingHash == 0) continue;
            (uint256[] memory lots, uint256 principal) = reader.openLots(id, generation);
            if (principal < custody.minBond()) continue;
            uint64 raw = uint64(principal / custody.bondUnit());
            if (raw == 0) continue;
            digest = keccak256(
                abi.encode(
                    digest,
                    id,
                    generation,
                    st.bindingHash,
                    uint256(raw),
                    keccak256(abi.encodePacked(lots))
                )
            );
            roster[n++] = Cand(
                id,
                generation,
                raw,
                raw,
                st.bindingHash,
                st.rootKeyHash,
                st.evmKeyHash,
                st.binding.operatorPayee,
                lots,
                0
            );
        }
        if (n < params.nMin || n < 4) {
            _record(
                origin,
                p,
                t,
                predecessor,
                digest,
                n < params.nMin ? Reason.Cardinality : Reason.MembershipChurn
            );
            return Outcome.NoCandidateRecorded;
        }
        assembly ("memory-safe") { mstore(roster, n) }
        return _reserve(origin, p, t, predecessor, digest, roster);
    }
}

abstract contract ReservationFlow is P85Flow {
    function _reserveFixture(bytes32 origin) internal returns (ElectionStorage.Outcome) {
        bytes memory production = address(election).code;
        address harness = address(new ReservationFixture(address(this)));
        vm.etch(address(election), harness.code);
        ElectionStorage.Outcome result =
            ReservationFixture(address(election)).reserveFixture(origin, production);
        assertEq(address(election).codehash, keccak256(production));
        return result;
    }
}
