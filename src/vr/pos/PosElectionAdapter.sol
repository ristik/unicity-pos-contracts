// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

// Loops are bounded: at most 16 committee members (VR's MAX_COMMITTEE) and the custody record batch (at most 32). VR calls this module only
// through contained steps (design section 3.3); the adapter calls the fixed, immutable P85 modules it is constructed with.
// forge-lint: disable-start(calls-loop, unsafe-typecast, unused-return)

import {AssignmentSeat} from "../../p85/P85Types.sol";
import {VRC} from "../VRConstants.sol";
import {VRCodec} from "../VRCodec.sol";
import {Binding, Member, IVR, IElectionModule, IVRRecordSource, VRRecord} from "../VRTypes.sol";
import {VRStandingView} from "../VRStandingView.sol";
import {ElectionPolicy, ElectionStorage} from "../../p85/ElectionPolicy.sol";
import {IStakeCustody, IPosAdapter} from "../../p85/IP85.sol";

/// @notice The two custody calls the adapter makes that `IStakeCustody` does not carry.
interface IPosCustody is IStakeCustody {
    function applyRootRecords(uint32 maxRecords) external;
    function exposureMemberDigest(bytes32 exposureId) external view returns (bytes32);
    function limits() external view returns (uint32 vMax, uint32 lMax, uint32 rMax, uint32 maxBatch);
}

/// @title PosElectionAdapter
/// @notice The P85 proof-of-stake stack behind the frozen `IElectionModule` interface, on its own PoS-genesis generation (design section
/// 3.8; a live PoA -> PoS switch is VT-17). It owns no state: every fact is P85's (election, custody) or VR's.
///
/// | Call | Behaviour |
/// |---|---|
/// | `elect` | maps P85's outcome; Reserved returns P85's own result id with `ready = false` |
/// | `outputOf` | Pending until P85 publishes (`finalizeCandidate`), NotMine for a foreign or lost result, Ready for a published, not lost, Reserved result: `frozenMembers`, custody's exposures and the frozen node words, with custody's exposure digest per member |
/// | `onRecords` | parks the non-provers of an Expired `OutputRejected` in VR's own segment (`ElectionPolicy.parkExpired`, #1303), and a kind-9 `PoPMissed` to `ElectionPolicy.parkMissed` (#1319), then `custody.applyRootRecords(n)` (custody pulls from the SealRegistry itself) |
/// | `onResolved`, `onGovernance` | no-ops: the economic policy stays in `GovernanceParams` under the multisig |
/// | `outputLost` | `ElectionPolicy` only, at the one place its `lost` bit is first set: `VR.invalidate(resultID, LOST)`, no try/catch |
///
/// **Liability holder.** The holder is custody itself (holder 0 of the generation): it writes the generic facts (design 3.9.2) in its own
/// storage in the same function as every liability mutation, so the adapter has nothing to mirror.
///
/// **Alignment (testnet prototype).** A member word is VR's binding word and the custody generation (the bond cycle) is the member
/// generation (#1286): the prototype requires an identity's VR binding words (current, or nonzero staged) to equal its P85 delegation; VR's
/// own binding-version counter is not compared. A result whose member does not match VR's current or
/// staged binding is never served (NotMine) and expires, so a misaligned identity cannot Fault the registry. Carry-over (native) boundaries
/// break custody's liability continuity; the adapter is then Faulted by its own records, which is the prototype's stated limit.
///
/// **Ack import order (design 3.8, loss row "after the acknowledgement block, before the Ack import").** Custody's `applyRootRecords` is
/// permissionless, so either consumer may import the committed Ack first. VR first: the result is still Reserved in P85, a loss marks it
/// and invalidates it in VR (Invalidated), and the imported pair then acknowledges it. Custody first: P85's result is resolved, a later
/// coverage change finds nothing reserved and invalidates nothing, VR still shows Published until it imports the pair, and then
/// Acknowledged. The committed outcome is the same (a committed H always wins); only the intermediate VR state depends on who imported
/// first (both orders are tested: PosLifecycle).
///
/// **Eligibility (astra, #92, #1286).** `ElectionPolicy` skips an identity whose delegation is not its VR binding words, so a
/// misaligned identity is never selected; at publication the adapter compares VR's complete candidate binding (node words, keys, payee)
/// under the frozen custody generation with the frozen binding hash, takes the words from VR and outputs the frozen custody generation, so a later `admitDelegation` cannot make an aligned frozen
/// snapshot unservable and a staged VR binding replaced at the same generation is not served.
///
/// **Measured limit (sol and astra, #92).** The PoS-capable VR build (callback caps 5.0 / 1.5 / 2.5 M) carries the P85 election, publication
/// and a one-record RecoveryAck, each with 20% headroom (elect 4.0 M, outputOf 1.2 M, onRecords 2.0 M), for a committee of at most 5 (K <= 5) drawn from an index of at most 8 identities of one lot each (the genesis script
/// refuses more; test/vr/pos/PosLimit.t.sol holds the cold callback figures; K = 6 is outside the supported profile: with the closures staged before the RecoveryAck its callback is 2.15 M, inside the 2.5 M cap but above 2.0 M). Against the PoA build's caps a RecoveryAck already faults at
/// K = 4, so this adapter is the PoS-capable build's module only.
///
/// Immutable, no proxy. `ELECTION` and `CUSTODY` are the generation's fixed modules.
contract PosElectionAdapter is IElectionModule, IPosAdapter {
    bytes32 public constant TAG = keccak256("unicity.vr.pos-p85.v1");
    /// @dev ElectionPolicy's BINDING_DOMAIN: the frozen binding hash is keccak(domain, id, generation, node word, key hash, node word, key hash, payee).
    bytes32 internal constant BINDING_DOMAIN = keccak256("unicity.p85.delegation-binding");

    // ---- gas bounds: the measured worst case x 5/4, below VR's caps (test/vr/pos/PosGas.t.sol) ----
    uint64 internal constant GAS_ELECT = 7_000_000;
    uint64 internal constant GAS_OUTPUT = 1_500_000;
    uint64 internal constant GAS_RECORD = 2_500_000;
    uint64 internal constant GAS_RESOLVED = 10_000;
    uint64 internal constant GAS_ATTACH = 10_000;
    uint64 internal constant GAS_DETACH = 10_000;
    uint64 internal constant GAS_GOV = 10_000;
    uint64 internal constant GAS_ADOPT = 10_000;

    address public immutable VR;
    ElectionPolicy public immutable ELECTION;
    IPosCustody public immutable CUSTODY;

    /// @dev The park of an Expired result failed (bft-core#1303 review P3-1): VR never redelivers a segment, so the result stays unparked.
    /// Parking only delays future eligibility, so the records still reach custody; the event makes the skip visible.
    event ParkSkipped(bytes32 indexed resultID);

    error NotVR();
    error NotElection();
    error BadArgument();
    /// @dev `attach` is refused: this module lives on its own PoS genesis generation (a live switch to it is VT-17).
    error NotSupported();

    modifier onlyVR() {
        if (msg.sender != VR) revert NotVR();
        _;
    }

    constructor(address vr, ElectionPolicy election, IPosCustody custody) {
        if (vr == address(0) || address(election) == address(0) || address(custody) == address(0)) {
            revert BadArgument();
        }
        VR = vr;
        ELECTION = election;
        CUSTODY = custody;
    }

    // =============================================================================================
    // metadata (read by VR at SetModule queue and activation time, and at genesis; never on a hook path)
    // =============================================================================================

    function moduleTag() external pure returns (bytes32) {
        return TAG;
    }

    function capabilities() external pure returns (uint32) {
        return VRC.CAP_LIABILITY_HOLDER;
    }

    function gasBounds()
        external
        pure
        returns (uint64, uint64, uint64, uint64, uint64, uint64, uint64, uint64)
    {
        return (
            GAS_ELECT,
            GAS_OUTPUT,
            GAS_RECORD,
            GAS_RESOLVED,
            GAS_ATTACH,
            GAS_DETACH,
            GAS_GOV,
            GAS_ADOPT
        );
    }

    /// @notice An election is due once the cadence (progress rounds past the last acknowledged rotation and past the last attempt) has
    /// passed, so the cadence is the interval after which work is overdue.
    function maxElectionInterval() external view returns (uint64 rounds) {
        (,,,,,, rounds,) = ELECTION.params();
    }

    /// @notice Custody is the liability holder (design 3.9: holder 0 of the PoS-prototype generation).
    function liabilityHolder() external view returns (address, bytes32) {
        return (address(CUSTODY), address(CUSTODY).codehash);
    }

    // =============================================================================================
    // contained steps (VR only)
    // =============================================================================================

    /// @notice Not a switch target: reports NotReady.
    function adoptionReady(bytes calldata) external pure returns (bytes memory) {
        return VRCodec.packStatus(VRC.STATUS_NOT_READY);
    }

    function attach(bytes calldata) external view onlyVR {
        revert NotSupported();
    }

    /// @dev Leaving a holder erases nothing (design 3.9.4): custody keeps consuming records permissionlessly.
    function detach() external onlyVR {}

    /// @notice Maps P85's outcome (design 3.8): Disabled, NotDue, Reserved (P85's own result id, `ready = false`: the result becomes
    /// Ready only after its possession proofs are in and `finalizeCandidate` has published it), NoCandidate.
    function elect(bytes calldata context) external onlyVR returns (bytes memory) {
        (uint8 err, VRCodec.Context memory c) = VRCodec.decodeContext(context);
        if (err != VRCodec.OK) revert BadArgument();
        ElectionStorage.Outcome o = ELECTION.elect(c.origin);
        if (o == ElectionStorage.Outcome.Reserved) {
            return VRCodec.packElect(
                VRC.ELECT_RESERVED, VRStandingView.enabled(VR), ELECTION.lastAttemptResult()
            );
        }
        if (o == ElectionStorage.Outcome.NotDue) {
            return VRCodec.packElect(VRC.ELECT_NOT_DUE, false, 0);
        }
        if (o == ElectionStorage.Outcome.NoCandidateRecorded) {
            return VRCodec.packElect(VRC.ELECT_NO_CANDIDATE, false, 0);
        }
        return VRCodec.packElect(VRC.ELECT_DISABLED, false, 0);
    }

    /// @notice Pending while P85 has not published the result, NotMine for a result that is not P85's open Reserved one (or is lost, or
    /// names a member VR does not hold as P85 does), Ready for a published, not lost, Reserved result.
    function outputOf(bytes32 resultId) external view returns (bytes memory) {
        if (resultId == bytes32(0)) return VRCodec.packStatus(VRC.STATUS_NOT_MINE);
        ElectionStorage.Result memory r = ELECTION.result(resultId);
        if (r.state != ElectionStorage.ResultState.Reserved) {
            return VRCodec.packStatus(VRC.STATUS_NOT_MINE);
        }
        ElectionStorage.Publication memory p = ELECTION.publication(resultId);
        if (p.lost) return VRCodec.packStatus(VRC.STATUS_NOT_MINE);
        if (!p.published) return VRCodec.packStatus(VRC.STATUS_PENDING);

        uint256 count = CUSTODY.assignmentSeatCount(r.assignmentID);
        bool standing = VRStandingView.enabled(VR);
        Member[] memory ms;
        if (count != 0) {
            ms = new Member[](count);
            for (uint256 i = 0; i < count; ++i) {
                AssignmentSeat memory seat = CUSTODY.assignmentSeat(r.assignmentID, i);
                Member memory m = _compactMember(seat, standing);
                if (m.id == 0) return VRCodec.packStatus(VRC.STATUS_NOT_MINE);
                ms[i] = m;
            }
        } else {
            ElectionStorage.Frozen[] memory f = ELECTION.frozenMembers(resultId);
            bytes32[] memory eids = CUSTODY.assignmentExposures(r.assignmentID);
            if (f.length == 0 || f.length > VRC.MAX_COMMITTEE || eids.length != f.length) {
                return VRCodec.packStatus(VRC.STATUS_NOT_MINE);
            }
            ms = new Member[](f.length);
            for (uint256 i = 0; i < f.length; ++i) {
                Member memory m =
                    standing ? _standingMember(resultId, f[i], eids[i]) : _member(f[i], eids[i]);
                if (m.id == 0) return VRCodec.packStatus(VRC.STATUS_NOT_MINE);
                ms[i] = m;
            }
        }
        VRCodec.OutputHeader memory h;
        h.resultId = resultId;
        h.predecessor = IVR(VR).lastAcked();
        h.attempt = r.attempt;
        h.snapshotDigest = p.snapshotDigest;
        h.policyDigest = p.policyDigest;
        return VRCodec.packOutput(h, ms);
    }

    function _compactMember(AssignmentSeat memory seat, bool standing)
        private
        view
        returns (Member memory m)
    {
        if (standing) {
            return Member(
                seat.binding.id,
                seat.binding.generation,
                seat.weight,
                seat.rawWeight,
                seat.binding.rootNode,
                seat.binding.rootKeyHash,
                seat.binding.evmNode,
                seat.binding.evmKeyHash,
                seat.binding.payee,
                seat.memberDigest
            );
        }
        ElectionStorage.Frozen memory f = ElectionStorage.Frozen(
            seat.binding.id, seat.binding.generation, seat.weight, seat.rawWeight, seat.bindingHash
        );
        Member memory b = IVR(VR).bindingOf(f.id, false);
        if (!_matches(b, f)) {
            b = IVR(VR).bindingOf(f.id, true);
            if (!_matches(b, f)) return m;
        }
        // #1286: the member generation is the frozen seat's custody generation, never VR's binding-version word
        b.generation = f.generation;
        b.weight = seat.weight;
        b.rawWeight = seat.rawWeight;
        b.exposureDigest = seat.memberDigest;
        return b;
    }

    function _standingMember(bytes32 resultId, ElectionStorage.Frozen memory f, bytes32 exposureId)
        private
        view
        returns (Member memory)
    {
        Binding memory b = IVR(VR).binding(ELECTION.frozenStandingBinding(resultId, f.id));
        bytes32 md = CUSTODY.exposureMemberDigest(exposureId);
        return Member(
            f.id,
            f.generation,
            f.weight,
            f.raw,
            b.rootNodeWord,
            b.rootKeyHash,
            b.evmNodeWord,
            b.evmKeyHash,
            b.payee,
            md != bytes32(0) ? md : keccak256(abi.encode(CUSTODY.exposureLots(exposureId)))
        );
    }

    /// @dev One frozen member as VR's member words: the quantized and raw weights and the exposure's frozen key hashes and operator payee
    /// (custody), the frozen custody generation, and the node words of the VR binding those frozen keys and payee identify under that
    /// generation (current, or nonzero staged). VR is the authority for the words, so a later `admitDelegation` cannot make an aligned frozen member
    /// unservable. A member VR does not hold as frozen is returned with id 0 (the caller serves nothing).
    function _member(ElectionStorage.Frozen memory f, bytes32 exposureId)
        internal
        view
        returns (Member memory m)
    {
        (,,,,, bytes32 rootKeyHash, bytes32 evmKeyHash, address payee,,) =
            CUSTODY.exposures(exposureId);
        Member memory b = IVR(VR).bindingOf(f.id, false);
        if (!_matches(b, f)) {
            b = IVR(VR).bindingOf(f.id, true);
            if (!_matches(b, f)) return m;
        }
        m.id = f.id;
        m.generation = f.generation;
        m.weight = f.weight;
        m.rawWeight = f.raw;
        m.rootNodeWord = b.rootNodeWord;
        m.rootKeyHash = rootKeyHash;
        m.evmNodeWord = b.evmNodeWord;
        m.evmKeyHash = evmKeyHash;
        m.payee = payee;
        bytes32 md = CUSTODY.exposureMemberDigest(exposureId);
        m.exposureDigest =
            md != bytes32(0) ? md : keccak256(abi.encode(CUSTODY.exposureLots(exposureId)));
    }

    /// @dev The candidate VR binding is the one P85 froze: a binding is present (VR's version word is nonzero; #1286: it is not compared
    /// with the custody generation), and the complete binding (node words, keys, payee) under the frozen custody generation hashes to the
    /// frozen `bindingHash` (ElectionPolicy's formula). So a staged VR binding replaced with other node words, keys or payee is not served.
    function _matches(Member memory b, ElectionStorage.Frozen memory f)
        private
        pure
        returns (bool)
    {
        if (b.generation == 0) return false;
        return keccak256(
            abi.encode(
            BINDING_DOMAIN,
            f.id,
            f.generation,
            b.rootNodeWord,
            b.rootKeyHash,
            b.evmNodeWord,
            b.evmKeyHash,
            b.payee
        )
        ) == f.bindingHash;
    }

    /// @notice Root records (design 3.8): custody pulls them from the SealRegistry itself, from its own cursor, up to the end of this
    /// segment (a custody that is ahead has nothing to do; one that is behind catches up, within its batch limit).
    ///
    /// **Parking (design 3.7.4 on the PoS stack, #1303).** First, every Expired `OutputRejected` of VR's own segment `[fromIndex, end)` is
    /// handed to `ElectionPolicy.parkExpired` with its ordered ready bitmap and record progress. The segment is VR's, never custody's
    /// cursor: custody's `applyRootRecords` is permissionless, so a custody that was front-run past the record still parks. P85 applies
    /// each result once and ignores foreign ones. Parking only delays future eligibility, so a failed call is contained here (and
    /// reported as `ParkSkipped`) and the records still reach custody.
    function onRecords(uint64 fromIndex, uint32 count) external onlyVR {
        if (VRStandingView.enabled(VR)) return;
        uint64 end = fromIndex + count;
        _parkForRecords(fromIndex, end);
        uint64 cursor = CUSTODY.recordCursor();
        if (cursor >= end) return;
        (,,, uint32 maxBatch) = CUSTODY.limits();
        uint64 n = end - cursor;
        if (n > maxBatch) n = maxBatch;
        CUSTODY.applyRootRecords(uint32(n));
    }

    function _parkForRecords(uint64 fromIndex, uint64 end) private {
        IVRRecordSource seal = IVRRecordSource(VRC.SEAL_REGISTRY);
        for (uint64 i = fromIndex; i < end; ++i) {
            VRRecord memory r = seal.recordAt(i);
            if (
                (r.kind != VRC.REC_POP_MISSED && r.kind != VRC.REC_OUTPUT_REJECTED)
                    || !VRCodec.recordWellFormed(r.kind, r.data)
            ) continue;
            bytes32 rid = bytes32(VRCodec.wordAt(r.data, 0));
            if (r.kind == VRC.REC_POP_MISSED) {
                try ELECTION.parkMissed(rid, uint16(VRCodec.wordAt(r.data, 2)), r.progress) {}
                catch {
                    emit ParkSkipped(rid);
                }
            } else if (
                r.kind == VRC.REC_OUTPUT_REJECTED && VRCodec.wordAt(r.data, 1) == VRC.REJ_EXPIRED
            ) {
                try ELECTION.parkExpired(rid, uint16(VRCodec.wordAt(r.data, 3)), r.progress) {}
                catch {
                    emit ParkSkipped(rid);
                }
            }
        }
    }

    /// @dev Economic policy stays in `GovernanceParams` under the multisig.
    function onResolved(bytes32, uint8) external onlyVR {}

    function onGovernance(bytes calldata) external onlyVR {}

    /// @notice The atomic loss (design 3.8 change 2): `ElectionPolicy` calls it where its `lost` bit is first set. `VR.invalidate` is total
    /// for its source (a no-op in every state but Reserved or Published), and neither call is inside a `try/catch`.
    function outputLost(bytes32 resultID) external {
        if (msg.sender != address(ELECTION)) revert NotElection();
        IVR(VR).invalidate(resultID, VRC.INVALID_LOST);
    }
}

// forge-lint: disable-end(calls-loop, unsafe-typecast, unused-return)
