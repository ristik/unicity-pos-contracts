// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

// Loops are bounded by the V ceiling (at most 128 identities) and L ceiling (at most 8 lots per generation).
// forge-lint: disable-start(calls-loop)

import {AssignmentSeat, Position} from "./P85Types.sol";
import {QualityRoster} from "../vr/QualityRoster.sol";
import {VRLayout} from "../vr/VRLayout.sol";
import {Mode, Classes, PolicySpec} from "./quality/QualityTypes.sol";
import {Service} from "./quality/Service.sol";
import {IQuality} from "../vr/Quality.sol";
import {Queue, Seat, QualityEvidence, Decision, Offer} from "./quality/QualityTypes.sol";
import {QualitySelectionEngine, QualitySelection} from "./quality/QualitySelection.sol";
import {IStakeCustody, IEvidence} from "./IP85.sol";

interface IStandingSnapshot {
    function standingEnabled() external view returns (bool);
    function standingState(uint64 id) external view returns (VRLayout.ConsentState memory);
    function standingOffer(uint64 id, uint64 version)
        external
        view
        returns (VRLayout.ConsentOffer memory);
}

/// @title EligibilityReader
/// @notice The stateless custody/evidence reading half of the election snapshot, split from ElectionPolicy to keep that contract under the
/// size limit. It holds no state and no authority: it answers views over custody and evidence, and ElectionPolicy supplies from its own
/// storage the delegated bindings these views cannot see. Its two sources are immutable and pinned by the manifest (ElectionPolicy
/// refuses a reader wired to other modules).
contract EligibilityReader {
    error CustodyRead();

    IStakeCustody public immutable CUSTODY;
    IEvidence public immutable EVIDENCE;

    bytes32 internal constant CONTRACTS_DOMAIN = keccak256("unicity.p85.contracts");

    constructor(address custody, address evidence) {
        CUSTODY = IStakeCustody(custody);
        EVIDENCE = IEvidence(evidence);
    }

    /// An incumbent can withdraw an offer, never its installed obligations.
    function carriedBinding(IQuality vr, uint64 id, uint64 generation, uint64 weight, bytes32 ref)
        external
        view
        returns (bytes32 binding, bytes32 root, bytes32 evm, address payee)
    {
        // forge-lint: disable-next-line(unused-return)
        (,,,, Seat[] memory old) = vr.qualityAssignment();
        for (uint256 i = 0; i < old.length; ++i) {
            Seat memory a = old[i];
            if (a.id != id) continue;
            require(
                a.generation == generation && weight <= a.weight
                    && keccak256(
                        abi.encode(
                            a.rootNodeWord, a.rootKeyHash, a.evmNodeWord, a.evmKeyHash, a.payee
                        )
                    ) == ref
            );
            binding = keccak256(
                abi.encode(
                    keccak256("unicity.p85.delegation-binding"),
                    id,
                    generation,
                    a.rootNodeWord,
                    a.rootKeyHash,
                    a.evmNodeWord,
                    a.evmKeyHash,
                    a.payee
                )
            );
            return (binding, a.rootKeyHash, a.evmKeyHash, a.payee);
        }
        revert CustodyRead();
    }

    function openLots(uint64 id, uint64 generation)
        external
        view
        returns (uint256[] memory ids, uint256 principal)
    {
        (principal,, ids) = QualityRoster.lots(CUSTODY, id, generation);
    }

    function choose(
        IQuality vr,
        QualitySelectionEngine engine,
        bytes32 origin,
        QualityEvidence calldata e,
        uint176 work
    ) external view returns (Decision memory d, Offer[] memory offers, uint176 next) {
        // forge-lint: disable-next-line(unused-return)
        (,,,, Seat[] memory old) = vr.qualityAssignment();
        Queue memory q = vr.qualityQueue();
        // The registry supplies an incumbent's staged ref only after checking
        // both authorizations. Distinguish payee-only changes from new authorities.
        uint16 proven = 0;
        uint16 changed = 0;
        uint16 rebound = 0;
        uint256 k = 0;
        for (uint256 i = 0; i < q.offers.length && k < old.length; ++i) {
            Offer memory a = q.offers[i];
            Seat memory seat = old[k];
            if (seat.id != a.id) continue;
            // forge-lint: disable-next-line(unsafe-typecast)
            uint16 bit = uint16(1 << k);
            if (q.excluded & bit != 0 && EVIDENCE.doubleSigned(a.id)) proven |= bit;
            if (
                a.eligible
                    && a.bindingRef
                        != keccak256(
                            abi.encode(
                                seat.rootNodeWord,
                                seat.rootKeyHash,
                                seat.evmNodeWord,
                                seat.evmKeyHash,
                                seat.payee
                            )
                        )
            ) {
                // k is a seat index, bounded by the 16-seat profile.
                // forge-lint: disable-start(unsafe-typecast)
                changed |= uint16(1 << k);
                if (!vr.sameAuthority(a.id, a.bindingRef)) rebound |= uint16(1 << k);
                // forge-lint: disable-end(unsafe-typecast)
            }
            ++k;
        }
        PolicySpec memory spec = vr.qualityPolicy();
        uint128 resume = 0;
        uint16 routine = 0;
        uint16 repair = 0;
        (uint16 moved, uint16 priorExcluded, uint32 marks) = vr.selectionChanges();
        if (work != 0) {
            (Classes memory c,) = Service.classify(old, e, spec);
            (resume, routine, repair) =
                QualitySelection.reopen(work, moved, q.excluded & ~priorExcluded, c.silent);
        }
        // The policy only consumes the decision.
        // forge-lint: disable-start(unused-return)
        (d,) = engine.select(
            spec,
            old,
            q,
            vr.prepared(),
            origin,
            e,
            vr.scheduledBoundary(),
            changed,
            rebound,
            proven,
            uint160(resume) | (uint160(marks) << 128)
        );
        // forge-lint: disable-end(unused-return)
        // Preserve the digest of the original queue. For custody only,
        // resolve a deferred proposal to the exact installed authority.
        uint256 deferred = d.mode == Mode.Routine ? rebound : changed;
        if (deferred != 0 && d.primary.length != 0) {
            IStandingSnapshot source = IStandingSnapshot(address(vr));
            uint256 j = 0;
            for (uint256 i = 0; i < old.length; ++i) {
                if (deferred & (1 << i) == 0 || d.departures[i] != 0) continue;
                Seat memory prior = old[i];
                while (q.offers[j].id != prior.id) ++j;
                Offer memory a = q.offers[j];
                a.eligible = false;
                a.bindingRef = keccak256(
                    abi.encode(
                        prior.rootNodeWord,
                        prior.rootKeyHash,
                        prior.evmNodeWord,
                        prior.evmKeyHash,
                        prior.payee
                    )
                );
                if (source.standingEnabled()) {
                    uint64 version = source.standingState(a.id).current;
                    VRLayout.ConsentOffer memory installed = source.standingOffer(a.id, version);
                    if (
                        installed.bindingRef != a.bindingRef
                            || installed.custodyGeneration != a.generation
                    ) revert CustodyRead();
                    a.consentDigest = installed.digest;
                }
            }
        }
        return (
            d,
            q.offers,
            QualitySelection.progress(d.resume, d.classes.silent, routine, repair, d.mode)
        );
    }

    /// @notice custody's assignment head: its lineage and epochs.
    function head(bytes32 assignmentID)
        external
        view
        returns (bytes32 lineage, uint64 rootEpoch, uint64 evmEpoch)
    {
        (, lineage, rootEpoch, evmEpoch,,,,,,,,,,,,) = _assignment(assignmentID);
    }

    /// @notice custody's assignment state and the digests it committed over its exposures and keys.
    function digests(bytes32 assignmentID)
        external
        view
        returns (uint8 state, bytes32 exposureDigest, bytes32 keyDigest)
    {
        (state,,,,,,,,,,,,, exposureDigest, keyDigest,) = _assignment(assignmentID);
    }

    function _assignment(bytes32 assignmentID)
        private
        view
        returns (
            uint8,
            bytes32,
            uint64,
            uint64,
            uint64,
            uint64,
            bool,
            bool,
            uint64,
            bool,
            uint64,
            uint64,
            bytes32,
            bytes32,
            bytes32,
            uint32
        )
    {
        (bool ok, bytes memory ret) = address(CUSTODY)
            .staticcall(abi.encodeCall(IStakeCustody.assignments, (assignmentID)));
        if (!ok) revert CustodyRead();
        return abi.decode(
            ret,
            (
                uint8,
                bytes32,
                uint64,
                uint64,
                uint64,
                uint64,
                bool,
                bool,
                uint64,
                bool,
                uint64,
                uint64,
                bytes32,
                bytes32,
                bytes32,
                uint32
            )
        );
    }

    /// @notice The EVM key hash of an exposure.
    function evmKeyHashOf(bytes32 exposureID) external view returns (bytes32 evmKeyHash) {
        (bool ok, bytes memory ret) =
            address(CUSTODY).staticcall(abi.encodeCall(IStakeCustody.exposures, (exposureID)));
        if (!ok) revert CustodyRead();
        (,,,,,, evmKeyHash) =
            abi.decode(ret, (bytes32, uint64, uint64, uint64, uint64, bytes32, bytes32));
    }

    /// @notice The state of a custody session.
    function sessionState(bytes32 resultID) external view returns (uint8 state) {
        (bool ok, bytes memory ret) =
            address(CUSTODY).staticcall(abi.encodeWithSignature("session(bytes32)", resultID));
        if (!ok) revert CustodyRead();
        (state,,,,) = abi.decode(ret, (uint8, bytes32, bytes32, uint64, bytes32));
    }

    /// @notice K's inputs: the incumbent assignment's custody digests, the digest of the policy terms it captured and the digest of the
    /// deployed modules (addresses and code hashes) the recovery authorization is made under.
    function kInputs(
        bytes32 incumbent,
        address election,
        address selection,
        address policySource,
        address roots
    )
        external
        view
        returns (
            bytes32 exposureDigest,
            bytes32 keyDigest,
            bytes32 policyDigest,
            bytes32 contractsDigest
        )
    {
        (,,,,,,,,,,,,, exposureDigest, keyDigest,) = _assignment(incumbent);
        policyDigest = keccak256(abi.encode(CUSTODY.policyTerms(incumbent)));
        contractsDigest = keccak256(
            abi.encode(
                CONTRACTS_DOMAIN,
                block.chainid,
                address(CUSTODY),
                address(CUSTODY).codehash,
                election,
                election.codehash,
                address(EVIDENCE),
                address(EVIDENCE).codehash,
                selection,
                selection.codehash,
                policySource,
                policySource.codehash,
                roots
            )
        );
    }

    /// @notice Whether a frozen member is still a valid primary at finalization: same open generation, no retirement request, not
    /// excluded, and the unreleased lots of its exposure still carry its committed weight.
    function covered(uint64 id, uint64 generation, uint64 weight, bytes32 exposureID)
        external
        view
        returns (bool)
    {
        return _covered(id, generation, weight, exposureID, true);
    }

    /// @notice Whether a member of a reserved result has kept its coverage since the snapshot, the predicate of a coverage LOSS: the same
    /// as `covered` without the retirement request. A retirement requested after the snapshot is not a loss (the exposure lots stay
    /// encumbered until their references close, so the committed weight is still backed), and the proven `lost` word must not depend
    /// on whether a third party called `reconcileCandidate`.
    function stillCovered(uint64 id, uint64 generation, uint64 weight, bytes32 exposureID)
        external
        view
        returns (bool)
    {
        return _covered(id, generation, weight, exposureID, false);
    }

    function _covered(
        uint64 id,
        uint64 generation,
        uint64 weight,
        bytes32 exposureID,
        bool retirementCounts
    ) private view returns (bool) {
        if (!_eligibleForCoverage(id, generation, retirementCounts, exposureID)) {
            return false;
        }
        uint256[] memory lots = CUSTODY.exposureLots(exposureID);
        uint256 backing = 0;
        for (uint256 j = 0; j < lots.length; ++j) {
            (uint256 remaining, uint256 category) = _lotWords(lots[j]);
            if (category == 4) return false;
            backing += remaining;
        }
        return backing >= uint256(weight) * CUSTODY.bondUnit();
    }

    function coveredSeat(
        uint64 id,
        uint64 generation,
        uint64 weight,
        bytes32 assignmentID,
        uint256 index,
        bool retirementCounts
    ) external view returns (bool) {
        AssignmentSeat memory locked = CUSTODY.assignmentSeat(assignmentID, index);
        bytes32 exposureID = locked.exposureID;
        uint256 lotID = locked.lotID;
        if (!_eligibleForCoverage(id, generation, retirementCounts, exposureID)) {
            return false;
        }
        (uint256 remaining, uint256 category) = _lotWords(lotID);
        return category != 4 && remaining >= uint256(weight) * CUSTODY.bondUnit();
    }

    function _eligibleForCoverage(
        uint64 id,
        uint64 generation,
        bool retirementCounts,
        bytes32 exposureID
    ) private view returns (bool) {
        (bool read, bytes memory ret) = address(CUSTODY)
            .staticcall(abi.encodeCall(IStakeCustody.positions, (id)));
        if (!read) revert CustodyRead();
        Position memory pos = abi.decode(ret, (Position));
        if (
            pos.owner == address(0) || (retirementCounts && pos.retirementRequested)
                || pos.generation != generation
                || (EVIDENCE.excluded(id)
                    && (retirementCounts || !CUSTODY.carriedExclusion(exposureID)))
        ) return false;
        return true;
    }

    /// @dev Only the first six words of the lot getter are read: (id, generation, initial, remaining, penalized, category).
    function _lotWords(uint256 lotID) private view returns (uint256 remaining, uint256 category) {
        address c = address(CUSTODY);
        bytes4 selector = IStakeCustody.lots.selector;
        bool ok;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, selector)
            mstore(add(ptr, 4), lotID)
            ok := staticcall(gas(), c, ptr, 0x24, ptr, 0xc0)
            ok := and(ok, iszero(lt(returndatasize(), 0xc0)))
            remaining := and(mload(add(ptr, 0x60)), 0xffffffffffffffffffffffffffffffff)
            category := and(mload(add(ptr, 0xa0)), 0xff)
        }
        if (!ok) revert CustodyRead();
    }

    /// @dev Every unreleased lot of the open generation, ascending, and their remaining principal.
}

// forge-lint: disable-end(calls-loop)
