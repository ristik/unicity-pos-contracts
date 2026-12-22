// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

// Loops are bounded by the immutable V/L/R/batch ceilings validated by custody at genesis.
// Fixed deployment modules are trusted; guard failures must revert the entire bounded operation.
// forge-lint: disable-start(require-revert-in-loop, calls-loop, reentrancy-no-eth)

import {
    AssignmentSeat,
    SeatBinding,
    Manifest,
    GenesisIdentity,
    Delegation,
    DelegationRequest,
    ElectionParams,
    ReserveInput,
    ReserveMember
} from "./P85Types.sol";
import {
    IRootRecords,
    IStakeCustody,
    IPolicySource,
    IEvidence,
    IGovernance,
    IPosAdapter
} from "./IP85.sol";
import {KeyLib} from "./KeyLib.sol";
import {Continuity} from "./Continuity.sol";
import {Selection} from "./Selection.sol";
import {SelectionEngine} from "./SelectionEngine.sol";
import {EligibilityReader} from "./EligibilityReader.sol";
import {VRC} from "../vr/VRConstants.sol";
import {StandingConsent} from "../vr/StandingConsent.sol";
import {IVRStanding, VRStandingView} from "../vr/VRStandingView.sol";

/// @dev The one VR view the eligibility check reads (`ValidatorRegistry.bindingOf`).
interface IVRBinding {
    struct Word {
        uint64 id;
        uint64 generation;
        uint64 weight;
        uint64 rawWeight;
        bytes32 rootNodeWord;
        bytes32 rootKeyHash;
        bytes32 evmNodeWord;
        bytes32 evmKeyHash;
        address payee;
        bytes32 exposureDigest;
    }

    function bindingOf(uint64 id, bool staged) external view returns (Word memory);
}

/// @title ElectionPolicy
/// @notice The bounded live index, the owner-authenticated `admitDelegation` mutator with its staged (binding, operatorPayee) storage and
/// replay nonces keyed by (StakingID, generation) (PR2), and the threshold election (PR3 slice 3): `elect(origin)` is called by the
/// system hook once per block, snapshots the first observed threshold, selects the successor committee over the frozen snapshot and
/// reserves it through custody, or records an ordered `NoCandidate`. Primary proof slots, finalization and the K body are slice 4.
///
/// `elect` never reverts for a reason the chain state can produce: a failure of the election or of the reservation is recorded as a
/// `NoCandidate` result and the existing authority continues. The only revert is a foreign caller.
///
/// `admitDelegation` is the sole post-genesis operator-payee nomination path. The signed payload is
/// (network, chain, ElectionPolicyAddress, admitDelegation, StakingID, generation, rootNodeID,
/// rootVerificationKey, evmNodeID, evmVerificationKey, operatorPayee, roleNonce, delegationNonce,
/// expiry); both the owner and the EVM key sign that exact digest.
abstract contract ElectionStorage {
    bytes32 internal constant DELEGATION_DOMAIN = keccak256("unicity.p85.admitDelegation");
    bytes32 internal constant BINDING_DOMAIN = keccak256("unicity.p85.delegation-binding");
    bytes32 internal constant SIGNING_DOMAIN = keccak256("unicity.p85.signing-binding");
    bytes32 internal constant RESULT_DOMAIN = keccak256("unicity.p85.election-result");
    bytes32 internal constant ASSIGNMENT_DOMAIN = keccak256("unicity.p85.primary-assignment");
    bytes32 internal constant SNAPSHOT_DOMAIN = keccak256("unicity.p85.election-snapshot");
    bytes32 internal constant POP_DOMAIN = keccak256("unicity.p85.assignment-pop");
    bytes32 internal constant POPSET_DOMAIN = keccak256("unicity.p85.pop-set");
    bytes32 internal constant BINDINGS_DOMAIN = keccak256("unicity.p85.frozen-bindings");
    bytes32 internal constant PRIMARY_DOMAIN = keccak256("unicity.p85.primary-commitment");
    bytes32 internal constant STANDING_PRIMARY_DOMAIN =
        keccak256("UNICITY_P85_STANDING_PRIMARY_V1");
    bytes32 internal constant K_DOMAIN = keccak256("unicity.p85.recovery-authorization");
    bytes32 internal constant CONTRACTS_DOMAIN = keccak256("unicity.p85.contracts");
    /// @dev The profile's fixed privileged caller (ureth `SYSTEM_CALLER`), the address the mandatory hook calls from.
    address internal constant SYSTEM_CALLER = address(0xff00000000000000000000000000000000000001);
    /// @dev #1303 (design 3.7.4 on the PoS stack): a parked identity is not eligible for this many root-progress rounds after the expiry
    /// record that parked it. Fixed, never escalated, and no owner override: eligibility resumes when it ends.
    uint64 internal constant PARK_PERIOD = 2 * VRC.LIFETIME;

    error NotFactory();
    error AlreadyInitialized();
    error NotInitialized();
    error ManifestMismatch();
    error NotCustody();
    error UnknownIdentity();
    error StaleGeneration();
    error RoleNonceMismatch();
    error DelegationNonceMismatch();
    error DelegationExpired();
    error ZeroPayee();
    error BadRootKey();
    error WrongRootKey();
    error BadOwnerAuthorization();
    error BadEvmPossession();
    error IndexFull();
    error NotSystem();
    error NotSelf();
    error InvalidParams();
    error CustodyRead();
    error NotReserved();
    error AlreadyPublished();
    error BatchSize();
    error NotMember(uint64 id);
    error WrongEvmKey(uint64 id);
    error BadPossession(uint64 id);
    error PoPConflict(uint64 id);
    error MissingProofs();
    error SessionNotOpen();
    error NotCovered(uint64 id);
    error CoverageLost();
    error NotEvidence();
    error ReferenceCapacity();

    event Initialized(bytes32 manifestHash);
    event DelegationAdmitted(
        uint64 indexed id, bytes32 bindingHash, address operatorPayee, uint64 nonce
    );
    event LiveIndexChanged(uint64 indexed id, bool included);
    event ElectionOpened(
        bytes32 indexed resultID,
        uint64 attempt,
        bytes32 assignmentID,
        bytes32 snapshotDigest,
        bytes32 origin
    );
    event NoCandidate(bytes32 indexed resultID, uint64 attempt, Reason reason, bytes32 origin);
    event ResultResolved(bytes32 indexed resultID, uint8 outcome);
    event PoPAccepted(bytes32 indexed resultID, uint64 indexed id, bytes32 signatureHash);
    event CandidatePublished(bytes32 indexed resultID, bytes32 primaryHash);
    event CoverageLostFor(bytes32 indexed resultID, uint64 indexed id);
    event Parked(bytes32 indexed resultID, uint64 indexed id, uint64 until);

    /// @dev Why an election produced no candidate. 1-4 are Selection.Reason; the others are the election's own.
    enum Reason {
        None,
        InvalidProfile,
        Cardinality,
        MembershipChurn,
        WeightChurn,
        ReferenceCapacity,
        ReservationRefused,
        InternalFailure
    }

    enum ResultState {
        None,
        Reserved,
        NoCandidate,
        Acknowledged,
        Recovered,
        Closed
    }

    /// @dev What one `elect` call did.
    enum Outcome {
        Disabled, // incomplete mandatory prefix, unresolved result, not initialized or unreadable clock
        NotDue, // no threshold reached
        Reserved,
        NoCandidateRecorded
    }

    /// @dev One frozen election identity record (design v5 section 5): the member, its generation, assigned weight and the hash of the
    /// complete delegated binding including the operator payee at snapshot time.
    struct Frozen {
        uint64 id;
        uint64 generation;
        uint64 weight; // the committed (quantized) weight q
        uint64 raw; // the raw bonded weight x the member's lots must cover
        bytes32 bindingHash;
    }

    /// @dev The fixed proof slots of one result (design v5 section 5): everything Prepare proves at the last certified EVM state. The
    /// first ten words are one hash each; `published` and `popCount` share the last. The K fields are written when the result is
    /// reserved and never change; `primaryHash`, `popSetDigest` and `published` are written by `finalizeCandidate`.
    struct Publication {
        bytes32 primaryHash;
        bytes32 kCommit; // the mandatory recovery-authorization commitment
        bytes32 incumbent; // K: the last acknowledged assignment this result replaces
        bytes32 incumbentExposureDigest; // K's custody exposure digest
        bytes32 incumbentKeyDigest; // K's custody key-history digest
        bytes32 policyDigest; // the policy terms captured by K's assignment
        bytes32 contractsDigest; // the module addresses and code hashes
        bytes32 snapshotDigest;
        bytes32 assignmentID;
        bytes32 popSetDigest; // standing roster fold on standing-consent chains
        bool published; // the last word packs, from the low-order byte: published (1), popCount (4), attempt (8)
        uint32 popCount;
        uint64 attempt; // the election attempt that produced the result (the root's own attempt number is another count)
        bool lost; // a member lost its coverage or eligibility after the snapshot: written once, never cleared (offset 13 of the last word)
    }

    /// @dev One member's possession proof: its EVM key and a signature by it over `popDigest`.
    struct PoPInput {
        uint64 id;
        bytes evmKey;
        bytes signature;
    }

    /// @dev The read-only view of the recovery authorization of one result (K is exactly the incumbent committee).
    struct RecoveryAuthorization {
        bytes32 resultID;
        bytes32 snapshotDigest;
        bytes32 incumbent;
        bytes32 incumbentExposureDigest;
        bytes32 incumbentKeyDigest;
        bytes32 policyDigest;
        bytes32 contractsDigest;
        bytes32 kCommit;
    }

    struct Result {
        ResultState state;
        Reason reason;
        uint64 attempt;
        uint64 progress;
        uint64 ucTime;
        uint32 policyID;
        bytes32 origin;
        bytes32 predecessor; // the last acknowledged assignment the election started from
        bytes32 assignmentID;
        bytes32 snapshotDigest;
    }

    struct Staged {
        Delegation binding;
        bytes32 bindingHash;
        uint64 nextNonce;
        // The key hashes of `binding`, kept beside it so a snapshot reads two words instead of two long byte strings per identity.
        bytes32 rootKeyHash;
        bytes32 evmKeyHash;
    }

    address public immutable FACTORY;
    // ElectionPolicy initializes and updates these slots. ElectionPublication shares them by delegatecall.
    // forge-lint: disable-start(uninitialized-state)
    bool public initialized;
    bytes32 public manifestHash;
    bytes32 public network;
    IStakeCustody public custody;
    IRootRecords public roots;
    IEvidence public evidence;
    SelectionEngine public selection;
    IPolicySource public policySource;
    uint32 public vMax;
    ElectionParams public params;

    /// @dev The anchors of the last acknowledged ordinary rotation (genesis at first). A RecoveryAck never moves them.
    uint64 public anchorProgress;
    uint64 public anchorTime;
    /// @dev The anchors of the last election attempt; a threshold is a cadence past both, so a NoCandidate retries one cadence later.
    uint64 public attemptProgress;
    uint64 public attemptTime;
    uint64 public attemptCursor;
    bytes32 public openResult; // the one unresolved result, zero when none

    mapping(bytes32 => Result) internal _results;
    mapping(bytes32 => Frozen[]) internal _frozen;
    uint32 public maxBatch;
    mapping(bytes32 => Publication) internal _publications;
    mapping(bytes32 => mapping(uint64 => bytes32)) internal _popHashes;

    mapping(uint64 => mapping(uint64 => Staged)) internal _staged;
    uint64[] internal _index;
    mapping(uint64 => uint32) internal _indexPosition; // 1-based; zero means absent
    EligibilityReader public reader;
    /// @dev The result of the last election attempt, reserved or NoCandidate: the system hook's attempt emits no log a client can read, so the
    /// outcome of the last attempt (and for a NoCandidate its Reason) is read as `result(lastAttemptResult)`. Appended last: no slot moves.
    bytes32 public lastAttemptResult;
    /// @dev VT-04 (design 3.8 changes 1 and 2): the PosElectionAdapter of a validator-registry generation, set from the manifest. It alone calls
    /// `elect` (the system hook calls VR, which calls the adapter) and it receives `outputLost` when a result is first marked lost. Zero on the
    /// plain P85 generation: SYSTEM_CALLER calls `elect` and there is no callback. Appended last: no slot moves.
    address public hookCaller;
    // forge-lint: disable-end(uninitialized-state)
    /// @dev VT-04 (astra, #92): the validator registry a VR generation's identities must be aligned with (zero on the plain P85
    /// generation). `_eligible` skips an identity whose delegation is not its VR binding, so a misaligned identity is never selected and
    /// cannot hold up rotations. Appended last: no slot moves.
    // forge-lint: disable-next-line(uninitialized-state)
    address internal registry;
    mapping(bytes32 => mapping(uint64 => bytes32)) public frozenStandingBinding;
    /// @dev #1303 (design 3.7.4 on the PoS stack): the root progress until which an identity is not eligible, written by `parkExpired` from an
    /// ordered Expired OutputRejected of one of this module's results. Future eligibility only: frozen results, exposures, retirement and
    /// claims are untouched. Appended last: no slot moves.
    mapping(uint64 => uint64) public parkedUntil;
    /// @dev The results whose Expired rejection has been applied: each is applied once, however often its record is delivered.
    mapping(bytes32 => bool) internal _parkedFor;
    /// @dev #1319: the results whose certified PoPMissed record has been applied (once per result, independent of `_parkedFor`). Appended last.
    mapping(bytes32 => bool) internal _missedFor;

    /// @param factory_ the deployment factory that will initialize this module, fixed at construction. The module is deployed first so
    /// the factory's own creation code stays small; only that factory can initialize it, and it can do so once.
    // forge-lint: disable-next-line(missing-zero-check)
    constructor(address factory_) {
        FACTORY = factory_;
    }

    /// @notice Seeds the genesis live index and staged bindings from the manifest. Custody has
    /// already assigned StakingIDs 1..n in manifest order.
    modifier whenInitialized() {
        _requireInitialized();
        _;
    }

    function _requireInitialized() private view {
        if (!initialized) revert NotInitialized();
    }

    function frozenMembers(bytes32 resultID) public view returns (Frozen[] memory out) {
        bytes32 assignmentID = _results[resultID].assignmentID;
        uint256 count = custody.assignmentSeatCount(assignmentID);
        if (count == 0) return _frozen[resultID];
        out = new Frozen[](count);
        for (uint256 i = 0; i < count; ++i) {
            AssignmentSeat memory m = custody.assignmentSeat(assignmentID, i);
            out[i] =
                Frozen(m.binding.id, m.binding.generation, m.weight, m.rawWeight, m.bindingHash);
        }
    }

    /// @notice The digest a member's EVM key signs to prove possession for one frozen result: it names the network, chain, this
    /// module, the result, its assignment and snapshot, the attempt and the member's identity, generation and EVM key. Registration and
    /// delegation signatures cover other domains and cannot substitute. For an id that is not a frozen member of the result the
    /// generation word is zero; every caller checks membership first.
    function popDigest(bytes32 resultID, uint64 id, bytes32 evmKeyHash)
        public
        view
        returns (bytes32)
    {
        Result storage r = _results[resultID];
        Frozen[] memory f = frozenMembers(resultID);
        uint64 generation = 0;
        for (uint256 i = 0; i < f.length; ++i) {
            if (f[i].id == id) generation = f[i].generation;
        }
        return keccak256(
            abi.encode(
                POP_DOMAIN,
                network,
                block.chainid,
                address(this),
                resultID,
                r.assignmentID,
                r.snapshotDigest,
                r.attempt,
                id,
                generation,
                evmKeyHash
            )
        );
    }
}

contract ElectionPolicy is ElectionStorage {
    address public immutable PUBLICATION_IMPL;
    bytes32 public immutable PUBLICATION_CODE_HASH;

    constructor(address factory_) ElectionStorage(factory_) {
        address impl = address(new ElectionPublication());
        PUBLICATION_IMPL = impl;
        PUBLICATION_CODE_HASH = impl.codehash;
    }

    function initialize(bytes32 manifestHash_, Manifest calldata m) external {
        if (msg.sender != FACTORY) revert NotFactory();
        if (initialized) revert AlreadyInitialized();
        if (m.election != address(this)) {
            revert ManifestMismatch();
        }
        initialized = true;
        manifestHash = manifestHash_;
        network = m.network;
        // forge-lint: disable-next-line(missing-events-access-control)
        custody = IStakeCustody(m.custody);
        roots = IRootRecords(m.roots);
        vMax = m.limits.vMax;
        // forge-lint: disable-next-line(missing-events-access-control)
        evidence = IEvidence(m.evidence);
        maxBatch = m.limits.maxBatch;
        if (m.selection.code.length == 0) revert InvalidParams();
        selection = SelectionEngine(m.selection);
        EligibilityReader r = EligibilityReader(m.reader);
        if (
            m.reader.code.length == 0 || address(r.CUSTODY()) != m.custody
                || address(r.EVIDENCE()) != m.evidence
        ) {
            revert InvalidParams();
        }
        reader = r;
        policySource = IPolicySource(m.policySource);
        // forge-lint: disable-next-line(missing-events-access-control)
        hookCaller = m.hookCaller;
        // forge-lint: disable-next-line(missing-events-access-control)
        registry = m.deployment;
        ElectionParams calldata p = m.electionParams;
        if (
            p.nMin == 0 || p.nTarget < p.nMin || p.nMax < p.nTarget || p.nMax > 16 || p.distDen == 0
                || p.cadenceRounds == 0 || p.cadenceSeconds == 0
        ) revert InvalidParams();
        params = p;
        anchorProgress = IRootRecords(m.roots).progress();
        anchorTime = IRootRecords(m.roots).ucTime();
        for (uint256 i = 0; i < m.identities.length; ++i) {
            GenesisIdentity calldata g = m.identities[i];
            // forge-lint: disable-next-line(unsafe-typecast)
            uint64 id = uint64(i + 1); // identities are bounded by vMax (a uint32)
            Staged storage s = _staged[id][1];
            s.binding = Delegation(g.rootNodeID, g.rootKey, g.evmNodeID, g.evmKey, g.operatorPayee);
            s.bindingHash = _bindingHash(id, 1, s.binding);
            s.rootKeyHash = keccak256(g.rootKey);
            s.evmKeyHash = keccak256(g.evmKey);
            _addIndex(id);
        }
        emit Initialized(manifestHash_);
    }

    /// @notice The digest both the owner and the EVM key sign.
    function delegationDigest(DelegationRequest calldata r) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                DELEGATION_DOMAIN,
                network,
                block.chainid,
                address(this),
                r.id,
                r.generation,
                r.binding.rootNodeID,
                keccak256(r.binding.rootKey),
                r.binding.evmNodeID,
                keccak256(r.binding.evmKey),
                r.binding.operatorPayee,
                r.roleNonce,
                r.delegationNonce,
                r.expiry
            )
        );
    }

    /// @notice Stage a future EVM binding and operator payee for (id, generation). Anyone may relay;
    /// authority is the owner's signature plus EVM-key possession over the exact payload. The
    /// delegation nonce is consumed atomically. Frozen election records, exact K and existing
    /// credits are untouched: a nomination affects only later election snapshots.
    function admitDelegation(
        DelegationRequest calldata r,
        bytes calldata ownerSignature,
        bytes calldata evmPossession
    ) external whenInitialized {
        // forge-lint: disable-start(unused-return)
        (
            address owner,,
            bytes32 activeRootKey,
            bytes32 stagedRootKey,
            uint64 generation,
            uint64 roleNonce,,,
        ) = custody.positions(r.id);
        // forge-lint: disable-end(unused-return)
        if (owner == address(0)) revert UnknownIdentity();
        if (generation != r.generation) revert StaleGeneration();
        if (roleNonce != r.roleNonce) revert RoleNonceMismatch();
        Staged storage s = _staged[r.id][r.generation];
        if (s.nextNonce != r.delegationNonce) revert DelegationNonceMismatch();
        if (r.expiry < roots.ucTime()) revert DelegationExpired();
        if (r.binding.operatorPayee == address(0)) revert ZeroPayee();
        if (r.binding.rootKey.length != KeyLib.KEY_LENGTH) revert BadRootKey();
        bytes32 rootHash = keccak256(r.binding.rootKey);
        if (rootHash != activeRootKey && (stagedRootKey == 0 || rootHash != stagedRootKey)) {
            revert WrongRootKey();
        }
        bytes32 digest = delegationDigest(r);
        address signer = KeyLib.recover(digest, ownerSignature);
        if (signer == address(0) || signer != owner) revert BadOwnerAuthorization();
        if (!KeyLib.verify(r.binding.evmKey, digest, evmPossession)) revert BadEvmPossession();
        bytes32 evmHash = keccak256(r.binding.evmKey);
        custody.registerEvmKey(r.id, evmHash);

        if (registry != address(0)) {
            custody.internSeatBinding(
                SeatBinding(
                    r.id,
                    r.generation,
                    r.binding.rootNodeID,
                    rootHash,
                    r.binding.evmNodeID,
                    evmHash,
                    r.binding.operatorPayee
                )
            );
        }
        s.binding = r.binding;
        s.rootKeyHash = rootHash;
        s.evmKeyHash = evmHash;
        s.bindingHash = _bindingHash(r.id, r.generation, r.binding);
        s.nextNonce = r.delegationNonce + 1;
        emit DelegationAdmitted(r.id, s.bindingHash, r.binding.operatorPayee, r.delegationNonce);
    }

    /// @notice Custody-only: reconcile the bounded live index with custody's open-lot state.
    function syncLiveIndex(uint64 id) external whenInitialized {
        if (msg.sender != address(custody)) revert NotCustody();
        // forge-lint: disable-start(unused-return)
        (,,,,,, uint32 openLots,,) = custody.positions(id);
        // forge-lint: disable-end(unused-return)
        bool included = openLots != 0;
        bool present = _indexPosition[id] != 0;
        if (included && !present) {
            _addIndex(id);
            emit LiveIndexChanged(id, true);
        } else if (!included && present) {
            uint32 slot = _indexPosition[id] - 1;
            uint64 last = _index[_index.length - 1];
            _index[slot] = last;
            _indexPosition[last] = slot + 1;
            _index.pop();
            delete _indexPosition[id];
            emit LiveIndexChanged(id, false);
        }
    }

    function _addIndex(uint64 id) private {
        if (_index.length >= vMax) revert IndexFull();
        _index.push(id);
        // forge-lint: disable-next-line(unsafe-typecast)
        _indexPosition[id] = uint32(_index.length); // bounded by vMax, a uint32
    }

    function _bindingHash(uint64 id, uint64 generation, Delegation memory d)
        private
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                BINDING_DOMAIN,
                id,
                generation,
                d.rootNodeID,
                keccak256(d.rootKey),
                d.evmNodeID,
                keccak256(d.evmKey),
                d.operatorPayee
            )
        );
    }

    // --- election ------------------------------------------------------------------------------

    /// @notice Custody-only: a reserved result ended. An acknowledged ordinary rotation moves the cadence anchors to the record's own
    /// anchors; a recovery restores the incumbent and moves nothing; a closed result leaves the anchors where they were. Results this
    /// module did not create are ignored.
    function resultResolved(bytes32 resultID, uint8 outcome, uint64 progress, uint64 ucTime)
        external
        whenInitialized
    {
        if (msg.sender != address(custody)) revert NotCustody();
        Result storage r = _results[resultID];
        if (r.state != ResultState.Reserved) return;
        if (outcome == 2) {
            r.state = ResultState.Acknowledged;
            anchorProgress = progress;
            anchorTime = ucTime;
        } else if (outcome == 4) {
            r.state = ResultState.Recovered;
        } else {
            r.state = ResultState.Closed;
        }
        if (openResult == resultID) openResult = bytes32(0);
        emit ResultResolved(resultID, outcome);
    }

    /// @notice The first block at which an election is due: the cadence past the last acknowledged ordinary rotation and past the last
    /// attempt, in ordinary progress rounds and in UC seconds. A threshold missed while an election was disabled is skipped, not
    /// replayed: the one election that runs is the first observed.
    function thresholds() public view returns (uint256 progress, uint256 ucTime) {
        return _thresholds(params.cadenceRounds, params.cadenceSeconds);
    }

    /// @dev A future emergency check can supply its own minimum interval without
    /// changing the ordinary cadence or the meaning of either certified anchor.
    function _thresholds(uint64 rounds, uint64 ucSeconds) internal view returns (uint256, uint256) {
        uint256 ap = anchorProgress > attemptProgress ? anchorProgress : attemptProgress;
        uint256 aTime = anchorTime > attemptTime ? anchorTime : attemptTime;
        return (ap + rounds, aTime + ucSeconds);
    }

    /// @notice The system hook's election step (design v5 section 5, step 4). `origin` is the authenticated root origin of the block.
    /// Never reverts for a chain-state reason: an election or reservation failure is stored as an ordered `NoCandidate`.
    function elect(bytes32 origin) external returns (Outcome) {
        if (msg.sender != (hookCaller == address(0) ? SYSTEM_CALLER : hookCaller)) {
            revert NotSystem();
        }
        if (!initialized || openResult != bytes32(0)) return Outcome.Disabled;
        (bool ok, uint64 p, uint64 t) = _clock();
        if (!ok) return Outcome.Disabled;
        (uint256 dueP, uint256 dueT) = thresholds();
        if (p < dueP || t < dueT) return Outcome.NotDue;
        bytes32 predecessor = bytes32(0);
        try custody.lastAckedAssignment() returns (bytes32 last) {
            predecessor = last;
        } catch {
            return Outcome.Disabled;
        }
        // A governed policy source activates its scheduled snapshot here: at an eligible, due boundary, before the election captures the
        // policy ID, so a builder, follower and replay agree on one ID per block. A source without governance (no such function) or a
        // refusal leaves the policy in force unchanged; the election never fails on it.
        try IGovernance(address(policySource)).activateDue(p, t) returns (bool) {} catch {}
        try this.electNow(origin, p, t, predecessor) returns (Outcome o) {
            return o;
        } catch {
            _record(origin, p, t, predecessor, bytes32(0), Reason.InternalFailure);
            return Outcome.NoCandidateRecorded;
        }
    }

    /// @dev Reads the clock and checks that every authenticated record has been applied; an incomplete prefix disables the election.
    function _clock() private view returns (bool ok, uint64 p, uint64 t) {
        uint64 count = 0;
        uint64 cursor = 0;
        try roots.recordCount() returns (uint64 c1) {
            count = c1;
        } catch {
            return (ok, p, t);
        }
        try custody.recordCursor() returns (uint64 c2) {
            cursor = c2;
        } catch {
            return (ok, p, t);
        }
        try roots.progress() returns (uint64 progress) {
            p = progress;
        } catch {
            return (ok, p, t);
        }
        try roots.ucTime() returns (uint64 ucTime) {
            t = ucTime;
        } catch {
            return (ok, p, t);
        }
        ok = cursor == count;
    }

    /// @dev Self-call so that every revert of the election body is caught by `elect` and the attempt is recorded instead.
    function electNow(bytes32 origin, uint64 p, uint64 t, bytes32 predecessor)
        external
        returns (Outcome)
    {
        if (msg.sender != address(this)) revert NotSelf();
        Continuity.Member[] memory o = reader.committed(predecessor);
        bool standing = VRStandingView.enabled(registry);
        (Cand[] memory c, bytes32 digest) =
            _eligible(_snapshotSeed(origin, p, t, predecessor), p, standing);
        Selection.Entry[] memory e = new Selection.Entry[](c.length);
        for (uint256 i = 0; i < c.length; ++i) {
            e[i] = Selection.Entry(c[i].id, c[i].binding, c[i].weight);
        }
        ElectionParams memory q = params;
        (Selection.Reason reason, Continuity.Member[] memory chosen) = selection.select(
            o,
            e,
            Selection.Config(
                q.nMin, q.nTarget, q.nMax, Continuity.Params(q.maxM, q.distNum, q.distDen)
            )
        );
        if (reason != Selection.Reason.None) {
            _record(origin, p, t, predecessor, digest, Reason(uint8(reason)));
            return Outcome.NoCandidateRecorded;
        }
        return _reserve(origin, p, t, predecessor, digest, c, chosen);
    }

    /// @dev One eligible identity of the snapshot with everything the reservation needs.
    struct Cand {
        uint64 id;
        uint64 generation;
        uint64 weight;
        bytes32 binding; // the signing binding the continuity rule compares
        bytes32 bindingHash; // the complete delegation record including the operator payee
        bytes32 rootKeyHash;
        bytes32 evmKeyHash;
        address payee;
        uint256[] lots;
        bytes32 consentDigest;
    }

    function _reserve(
        bytes32 origin,
        uint64 p,
        uint64 t,
        bytes32 predecessor,
        bytes32 digest,
        Cand[] memory c,
        Continuity.Member[] memory chosen
    ) private returns (Outcome) {
        uint64 attempt = attemptCursor + 1;
        bytes32 resultID = _resultID(predecessor, attempt, origin);
        ReserveInput memory in_ = ReserveInput({
            resultID: resultID,
            assignmentID: keccak256(abi.encode(ASSIGNMENT_DOMAIN, resultID)),
            lineage: bytes32(0),
            attempt: attempt,
            rootEpoch: 0,
            evmEpoch: 0,
            incumbentAssignmentID: predecessor,
            members: new ReserveMember[](chosen.length)
        });
        {
            (bytes32 lineage, uint64 rootEpoch, uint64 evmEpoch) = reader.head(predecessor);
            in_.lineage = lineage;
            in_.rootEpoch = rootEpoch + 1;
            in_.evmEpoch = evmEpoch + 1;
        }
        uint256 k = 0;
        bytes32 roster;
        for (uint256 i = 0; i < chosen.length; ++i) {
            while (c[k].id != chosen[i].id) ++k;
            in_.members[i] = ReserveMember(
                c[k].id,
                chosen[i].weight, // q, quantized over the chosen committee
                c[k].weight, // x
                c[k].rootKeyHash,
                c[k].evmKeyHash,
                c[k].payee,
                c[k].lots
            );
            if (c[k].consentDigest != 0) {
                // forge-lint: disable-next-line(uninitialized-local)
                if (roster == 0) roster = StandingConsent.ROSTER_DOMAIN;
                roster = keccak256(abi.encode(roster, c[k].id, c[k].consentDigest));
            }
        }
        try custody.reserveCandidate(in_) returns (bytes32) {}
        catch (bytes memory err) {
            // forge-lint: disable-next-line(unsafe-typecast)
            Reason why = err.length >= 4 && bytes4(err) == ReferenceCapacity.selector
                ? Reason.ReferenceCapacity
                : Reason.ReservationRefused;
            _record(origin, p, t, predecessor, digest, why);
            return Outcome.NoCandidateRecorded;
        }
        Result storage r = _results[resultID];
        r.state = ResultState.Reserved;
        r.attempt = attempt;
        r.progress = p;
        r.ucTime = t;
        r.policyID = policySource.currentPolicyID();
        r.origin = origin;
        r.predecessor = predecessor;
        r.assignmentID = in_.assignmentID;
        r.snapshotDigest = digest;
        if (custody.assignmentSeatCount(in_.assignmentID) == 0) {
            Frozen[] storage f = _frozen[resultID];
            k = 0;
            for (uint256 i = 0; i < chosen.length; ++i) {
                while (c[k].id != chosen[i].id) ++k;
                f.push(
                    Frozen(
                        c[k].id, c[k].generation, chosen[i].weight, c[k].weight, c[k].bindingHash
                    )
                );
                if (roster != 0) {
                    frozenStandingBinding[resultID][c[k].id] =
                        _standingRef(_staged[c[k].id][c[k].generation]);
                }
            }
        }
        _openPublication(resultID, in_.assignmentID, predecessor, digest);
        attemptCursor = attempt;
        attemptProgress = p;
        attemptTime = t;
        lastAttemptResult = resultID;
        openResult = resultID;
        emit ElectionOpened(resultID, attempt, in_.assignmentID, digest, origin);
        if (roster != 0) this.publishStandingCandidate(resultID, roster);
        return Outcome.Reserved;
    }

    /// @dev Stores an ordered NoCandidate: the attempt is consumed, nothing is reserved, no root record is produced.
    function _record(
        bytes32 origin,
        uint64 p,
        uint64 t,
        bytes32 predecessor,
        bytes32 digest,
        Reason why
    ) private {
        uint64 attempt = attemptCursor + 1;
        bytes32 resultID = _resultID(predecessor, attempt, origin);
        Result storage r = _results[resultID];
        r.state = ResultState.NoCandidate;
        r.reason = why;
        r.attempt = attempt;
        r.progress = p;
        r.ucTime = t;
        r.origin = origin;
        r.predecessor = predecessor;
        r.snapshotDigest = digest;
        attemptCursor = attempt;
        attemptProgress = p;
        attemptTime = t;
        lastAttemptResult = resultID;
        emit NoCandidate(resultID, attempt, why, origin);
    }

    function _resultID(bytes32 predecessor, uint64 attempt, bytes32 origin)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                RESULT_DOMAIN, network, block.chainid, address(this), predecessor, attempt, origin
            )
        );
    }

    /// @dev The delegation is the identity's VR binding: VR's exact current binding or its nonzero staged one (#1286). The generation is
    /// custody's bond cycle, not VR's: it is bound into the delegation's binding hash and the frozen record, so VR's binding-version word
    /// is only a presence check here (zero: no such binding).
    function _vrAligned(uint64 id, Delegation storage d) private view returns (bool) {
        bytes32 rootKeyHash = keccak256(d.rootKey);
        bytes32 evmKeyHash = keccak256(d.evmKey);
        for (uint8 k = 0; k < 2; ++k) {
            // `ValidatorRegistry.bindingOf` returns a ten-word static struct; only words 1 (generation: presence), 4 to 7 and 8 (payee) are read, straight
            // from the return data (VR is this generation's fixed registry; a short return reverts). Decoding the whole struct costs the size
            // this module does not have (EIP-170).
            (bool ok, bytes memory r) =
                registry.staticcall(abi.encodeCall(IVRBinding.bindingOf, (id, k == 1)));
            require(ok && r.length == 320);
            uint256 gen;
            bytes32 rootNode;
            bytes32 rootHash;
            bytes32 evmNode;
            bytes32 evmHash;
            address payee;
            assembly ("memory-safe") {
                gen := mload(add(r, 64))
                rootNode := mload(add(r, 160))
                rootHash := mload(add(r, 192))
                evmNode := mload(add(r, 224))
                evmHash := mload(add(r, 256))
                payee := mload(add(r, 288))
            }
            if (
                gen != 0 && rootNode == d.rootNodeID && rootHash == rootKeyHash
                    && evmNode == d.evmNodeID && evmHash == evmKeyHash && payee == d.operatorPayee
            ) return true;
        }
        return false;
    }

    /// @dev The snapshot's eligible identities, ascending by StakingID. Primary eligibility (design v5 section 5): no earlier
    /// retirement request or exclusion (the reader's position checks), a delegated binding of the open generation whose root key is the
    /// identity's current or staged root key (checked here, against this contract's staged bindings), whose EVM key custody registered,
    /// and principal of at least B_min with a positive assigned weight (the reader's weight checks). An identity parked past `p` (#1303) is
    /// skipped.
    function _eligible(bytes32 seed, uint64 p, bool standing)
        private
        view
        returns (Cand[] memory out, bytes32 digest)
    {
        EligibilityReader.Pos[] memory ps = reader.positions(_index);
        Cand[] memory tmp = new Cand[](ps.length);
        EligibilityReader.Delegated[] memory dl = new EligibilityReader.Delegated[](ps.length);
        uint256 n = 0;
        for (uint256 i = 0; i < ps.length; ++i) {
            if (!standing && parkedUntil[ps[i].id] > p) continue;
            Staged storage s = _staged[ps[i].id][ps[i].generation];
            if (s.bindingHash == bytes32(0)) continue;
            bytes32 rk = s.rootKeyHash;
            if (
                rk != ps[i].rootKeyHash
                    && (ps[i].stagedRootKeyHash == bytes32(0) || rk != ps[i].stagedRootKeyHash)
            ) {
                continue;
            }
            if (standing) {
                bytes32 consent = _standingDigest(ps[i].id, ps[i].generation, s);
                if (consent == 0) continue;
                tmp[n].consentDigest = consent;
            } else if (registry != address(0) && !_vrAligned(ps[i].id, s.binding)) {
                continue;
            }
            tmp[n].id = ps[i].id;
            tmp[n].generation = ps[i].generation;
            tmp[n].bindingHash = s.bindingHash;
            tmp[n].rootKeyHash = rk;
            tmp[n].evmKeyHash = s.evmKeyHash;
            tmp[n].payee = s.binding.operatorPayee;
            dl[n] = EligibilityReader.Delegated(
                ps[i].id, ps[i].generation, rk, s.evmKeyHash, s.bindingHash
            );
            ++n;
        }
        assembly ("memory-safe") {
            mstore(dl, n)
        }
        EligibilityReader.Weighted[] memory w;
        (w, digest) = reader.weights(dl, seed);
        out = new Cand[](w.length);
        uint256 k = 0;
        for (uint256 i = 0; i < w.length; ++i) {
            while (tmp[k].id != w[i].id) ++k;
            out[i] = tmp[k];
            out[i].weight = w[i].weight;
            out[i].lots = w[i].lots;
            out[i].binding = w[i].binding;
        }
    }

    function _standingDigest(uint64 id, uint64 generation, Staged storage s)
        private
        view
        returns (bytes32 digest)
    {
        bytes32 ref = _standingRef(s);
        // forge-lint: disable-next-line(unused-return)
        (, digest) = IVRStanding(registry).liveStandingConsent(id, generation, ref, true);
        if (digest == 0) {
            // forge-lint: disable-next-line(unused-return)
            (, digest) = IVRStanding(registry).liveStandingConsent(id, generation, ref, false);
        }
    }

    function _standingRef(Staged storage s) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                s.binding.rootNodeID,
                s.rootKeyHash,
                s.binding.evmNodeID,
                s.evmKeyHash,
                s.binding.operatorPayee
            )
        );
    }

    /// @dev The header every snapshot digest is folded from: network, chain, this module, origin, progress, UC time, policy snapshot,
    /// predecessor and attempt. The reader folds each eligible identity into it.
    function _snapshotSeed(bytes32 origin, uint64 p, uint64 t, bytes32 predecessor)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                SNAPSHOT_DOMAIN,
                network,
                block.chainid,
                address(this),
                origin,
                p,
                t,
                policySource.currentPolicyID(),
                predecessor,
                attemptCursor + 1
            )
        );
    }

    // --- primary assembly and K (slice 4) --------------------------------------------------------

    /// @dev Written when the result is reserved: K is exactly the incumbent committee, so its commitment is custody's own digests of
    /// the last acknowledged assignment plus the policy terms it captured and the deployed modules, all bound to the result.
    function _openPublication(
        bytes32 resultID,
        bytes32 assignmentID,
        bytes32 incumbent,
        bytes32 snapshotDigest
    ) private {
        Publication storage pub = _publications[resultID];
        pub.incumbent = incumbent;
        (
            pub.incumbentExposureDigest,
            pub.incumbentKeyDigest,
            pub.policyDigest,
            pub.contractsDigest
        ) =
            reader.kInputs(
                incumbent, address(this), address(selection), address(policySource), address(roots)
            );
        pub.snapshotDigest = snapshotDigest;
        pub.assignmentID = assignmentID;
        pub.attempt = _results[resultID].attempt;
        pub.kCommit = keccak256(
            abi.encode(
                K_DOMAIN,
                network,
                block.chainid,
                resultID,
                snapshotDigest,
                incumbent,
                pub.incumbentExposureDigest,
                pub.incumbentKeyDigest,
                pub.policyDigest,
                pub.contractsDigest
            )
        );
    }

    function submitAssignmentPoPs(bytes32, PoPInput[] calldata) external {
        _publicationStep();
    }

    function finalizeCandidate(bytes32) external {
        _publicationStep();
    }

    function publishStandingCandidate(bytes32, bytes32) external {
        if (msg.sender != address(this)) revert NotSelf();
        _publicationStep();
    }

    function coverageChanged(uint64) external {
        _publicationStep();
    }

    function reconcileCandidate(bytes32) external returns (bool) {
        return abi.decode(_publicationStep(), (bool));
    }

    function parkExpired(bytes32, uint16, uint64) external {
        _publicationStep();
    }

    function parkMissed(bytes32, uint16, uint64) external {
        _publicationStep();
    }

    function _publicationStep() private returns (bytes memory) {
        // The selector-specific entry points forward only to the fixed publication implementation.
        if (PUBLICATION_IMPL.codehash != PUBLICATION_CODE_HASH) revert ManifestMismatch();
        // forge-lint: disable-next-line(controlled-delegatecall)
        (bool ok, bytes memory ret) = PUBLICATION_IMPL.delegatecall(msg.data);
        if (!ok) {
            assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        }
        return ret;
    }

    function publication(bytes32 resultID) external view returns (Publication memory) {
        return _publications[resultID];
    }

    function popHash(bytes32 resultID, uint64 id) external view returns (bytes32) {
        return _popHashes[resultID][id];
    }

    /// @notice The recovery authorization of a result: K, its custody commitments, the captured policies and the deployment.
    function recoveryAuthorization(bytes32 resultID)
        external
        view
        returns (RecoveryAuthorization memory a)
    {
        Publication storage p = _publications[resultID];
        return RecoveryAuthorization(
            resultID,
            p.snapshotDigest,
            p.incumbent,
            p.incumbentExposureDigest,
            p.incumbentKeyDigest,
            p.policyDigest,
            p.contractsDigest,
            p.kCommit
        );
    }

    function result(bytes32 resultID) external view returns (Result memory) {
        return _results[resultID];
    }

    function delegation(uint64 id, uint64 generation)
        external
        view
        returns (Delegation memory binding, bytes32 bindingHash, uint64 nextNonce)
    {
        Staged storage s = _staged[id][generation];
        return (s.binding, s.bindingHash, s.nextNonce);
    }

    function liveCount() external view returns (uint32) {
        // forge-lint: disable-next-line(unsafe-typecast)
        return uint32(_index.length); // bounded by vMax, a uint32
    }

    function isIndexed(uint64 id) external view returns (bool) {
        return _indexPosition[id] != 0;
    }

    function liveIndexAt(uint32 i) external view returns (uint64) {
        return _index[i];
    }
}

// forge-lint: disable-end(require-revert-in-loop, calls-loop, reentrancy-no-eth)

/// @dev Fixed publication implementation. Every mutation uses the election's storage and entry points.
contract ElectionPublication is ElectionStorage {
    constructor() ElectionStorage(address(0)) {}

    /// @notice Store the possession proofs of frozen members of a reserved result. Anyone may relay; a proof is valid only as a
    /// signature by the member's frozen EVM key over `popDigest`. An exact repeat is a no-op, a different proof for a stored slot is
    /// refused, and nothing is accepted once the result is published or no longer reserved.
    function submitAssignmentPoPs(bytes32 resultID, PoPInput[] calldata pops)
        external
        whenInitialized
    {
        if (VRStandingView.enabled(registry)) revert BadPossession(0);
        Result storage r = _results[resultID];
        Publication storage pub = _publications[resultID];
        if (r.state != ResultState.Reserved) revert NotReserved();
        if (pub.published) revert AlreadyPublished();
        if (pub.lost) revert CoverageLost();
        if (pops.length == 0 || pops.length > maxBatch) revert BatchSize();
        Frozen[] memory f = frozenMembers(resultID);
        bool compact = custody.assignmentSeatCount(r.assignmentID) != 0;
        bytes32[] memory eids;
        if (!compact) eids = custody.assignmentExposures(r.assignmentID);
        for (uint256 n = 0; n < pops.length; ++n) {
            PoPInput calldata pop = pops[n];
            uint256 pos = f.length;
            for (uint256 i = 0; i < f.length; ++i) {
                if (f[i].id == pop.id) pos = i;
            }
            if (pos == f.length) revert NotMember(pop.id);
            bytes32 evmKeyHash = keccak256(pop.evmKey);
            // Each proof in the bounded batch checks its own frozen key.
            // forge-lint: disable-start(calls-loop)
            bytes32 frozenKey = compact
                ? custody.assignmentSeat(r.assignmentID, pos).binding.evmKeyHash
                : reader.evmKeyHashOf(eids[pos]);
            // forge-lint: disable-end(calls-loop)
            if (frozenKey != evmKeyHash) revert WrongEvmKey(pop.id);
            if (!KeyLib.verify(pop.evmKey, popDigest(resultID, pop.id, evmKeyHash), pop.signature))
            {
                revert BadPossession(pop.id);
            }
            bytes32 h = keccak256(pop.signature);
            bytes32 stored = _popHashes[resultID][pop.id];
            if (stored == h) continue;
            if (stored != bytes32(0)) revert PoPConflict(pop.id);
            _popHashes[resultID][pop.id] = h;
            ++pub.popCount;
            emit PoPAccepted(resultID, pop.id, h);
        }
    }

    /// @notice Publish a reserved result: every member has a stored proof, the session and the assignment are still open, and every
    /// member is still eligible and fully covered by the unreleased lots of its exposure. A result that cannot be published stays
    /// reserved until the root orders its rejection. Publishing derives the primary commitment and writes the fixed proof slots.
    function finalizeCandidate(bytes32 resultID) external whenInitialized {
        if (VRStandingView.enabled(registry)) revert BadPossession(0);
        _finalize(resultID, false, 0);
    }

    function publishStandingCandidate(bytes32 resultID, bytes32 roster) external whenInitialized {
        if (msg.sender != address(this)) revert NotSelf();
        _finalize(resultID, true, roster);
    }

    function _finalize(bytes32 resultID, bool standing, bytes32 roster) private {
        Result storage r = _results[resultID];
        Publication storage pub = _publications[resultID];
        if (r.state != ResultState.Reserved) revert NotReserved();
        if (pub.published) revert AlreadyPublished();
        Frozen[] memory f = frozenMembers(resultID);
        if (pub.lost) revert CoverageLost();
        if (!standing && pub.popCount != f.length) revert MissingProofs();
        (uint8 asgState, bytes32 exposureDigest, bytes32 keyDigest) = reader.digests(r.assignmentID);
        if (asgState != 1 || reader.sessionState(resultID) != 1) revert SessionNotOpen();
        bool compact = custody.assignmentSeatCount(r.assignmentID) != 0;
        bytes32[] memory eids;
        if (!compact) eids = custody.assignmentExposures(r.assignmentID);
        bytes32 popSet = standing ? roster : POPSET_DOMAIN;
        // the frozen delegation records (the root and EVM node ids, keys and payee of each member) are part of the commitment: the root
        // recomputes each member's binding hash from the identity record it is shown, so a renamed node is a different primary
        bytes32 bindings = BINDINGS_DOMAIN;
        // Publication checks current lot coverage for every member of the bounded committee.
        // forge-lint: disable-start(calls-loop)
        for (uint256 i = 0; i < f.length; ++i) {
            bool covered = compact
                ? reader.coveredSeat(
                    f[i].id,
                    f[i].generation,
                    f[i].raw,
                    custody.assignmentSeat(r.assignmentID, i).lotID,
                    !standing
                )
                : standing
                    ? reader.stillCovered(f[i].id, f[i].generation, f[i].raw, eids[i])
                    : reader.covered(f[i].id, f[i].generation, f[i].raw, eids[i]);
            if (!covered) {
                revert NotCovered(f[i].id);
            }
            if (!standing) {
                popSet = keccak256(abi.encode(popSet, f[i].id, _popHashes[resultID][f[i].id]));
            }
            bindings = keccak256(abi.encode(bindings, f[i].id, f[i].bindingHash));
        }
        // forge-lint: disable-end(calls-loop)
        pub.popSetDigest = popSet;
        pub.primaryHash = keccak256(
            abi.encode(
                standing ? STANDING_PRIMARY_DOMAIN : PRIMARY_DOMAIN,
                network,
                block.chainid,
                address(custody),
                address(this),
                resultID,
                r.assignmentID,
                r.predecessor,
                pub.attempt,
                r.snapshotDigest,
                exposureDigest,
                keyDigest,
                popSet,
                bindings
            )
        );
        pub.published = true;
        emit CandidatePublished(resultID, pub.primaryHash);
    }

    /// @notice Evidence-only: an identity was excluded or had a penalty settled. If it is a member of the open, reserved result and no longer
    /// covers its committed weight, the result is marked lost (published or not): a primary that passes Prepare must not predate a slash.
    function coverageChanged(uint64 id) external whenInitialized {
        if (msg.sender != address(evidence)) revert NotEvidence();
        bytes32 resultID = openResult;
        if (resultID == bytes32(0) || _results[resultID].state != ResultState.Reserved) return;
        Frozen[] memory f = frozenMembers(resultID);
        for (uint256 i = 0; i < f.length; ++i) {
            if (f[i].id == id) {
                _checkMember(resultID, i, f[i]);
                return;
            }
        }
    }

    /// @notice Anyone: re-check every member of a reserved result against its committed weight and mark the result lost if one fell
    /// short. Marking is permanent and never releases anything; it is the backstop for changes the event-driven path cannot see.
    function reconcileCandidate(bytes32 resultID) external whenInitialized returns (bool) {
        if (_results[resultID].state != ResultState.Reserved) revert NotReserved();
        Frozen[] memory f = frozenMembers(resultID);
        for (uint256 i = 0; i < f.length; ++i) {
            _checkMember(resultID, i, f[i]);
        }
        return _publications[resultID].lost;
    }

    /// @notice The hook caller (the PosElectionAdapter) only: an ordered Expired OutputRejected of `resultID` at root progress `p`, with the
    /// ready bitmap the root ordered (design 3.7.4 on the PoS stack, #1303). Applied once per result, in any state, so a custody cursor
    /// that already moved past the record changes nothing. The members of the committed predecessor (the incumbents) are never parked. Of
    /// the others, a published result parks those whose bit is clear (bit i is the i-th frozen member), an unpublished one those without a
    /// stored assignment PoP. Parking only delays future eligibility, by `PARK_PERIOD` from `p`. A foreign or unknown result changes nothing.
    function parkExpired(bytes32 resultID, uint16 readyBitmap, uint64 p) external whenInitialized {
        if (msg.sender != hookCaller) revert NotSystem();
        if (VRStandingView.enabled(registry)) return;
        Result storage r = _results[resultID];
        if (r.assignmentID == bytes32(0) || _parkedFor[resultID]) return;
        _parkedFor[resultID] = true;
        bool published = _publications[resultID].published;
        Frozen[] memory f = frozenMembers(resultID);
        Continuity.Member[] memory o = reader.committed(r.predecessor);
        uint64 until = p + PARK_PERIOD;
        for (uint256 i = 0; i < f.length; ++i) {
            uint64 id = f[i].id;
            bool incumbent = false;
            for (uint256 k = 0; k < o.length; ++k) {
                if (o[k].id == id) incumbent = true;
            }
            if (incumbent) continue;
            if (published ? (readyBitmap >> i) & 1 != 0 : _popHashes[resultID][id] != bytes32(0)) {
                continue;
            }
            if (parkedUntil[id] < until) parkedUntil[id] = until;
            emit Parked(resultID, id, until);
        }
    }

    /// @notice The hook caller only: a root-certified PoPMissed record for a published result at root progress `p` (bft-core#1319). Bit i
    /// of `missedBitmap` is the i-th frozen member, parked for `PARK_PERIOD` from `p`, incumbents included. Applied once per result,
    /// independent of `parkExpired`. Bits at or beyond the frozen length are ignored. Only `_eligible` reads the park.
    function parkMissed(bytes32 resultID, uint16 missedBitmap, uint64 p) external whenInitialized {
        if (msg.sender != hookCaller) revert NotSystem();
        if (VRStandingView.enabled(registry)) return;
        if (!_publications[resultID].published || _missedFor[resultID]) return;
        _missedFor[resultID] = true;
        Frozen[] memory f = frozenMembers(resultID);
        uint64 until = p + PARK_PERIOD;
        for (uint256 i = 0; i < f.length; ++i) {
            if ((missedBitmap >> i) & 1 == 0) continue;
            uint64 id = f[i].id;
            if (parkedUntil[id] < until) parkedUntil[id] = until;
            emit Parked(resultID, id, until);
        }
    }

    function _checkMember(bytes32 resultID, uint256 index, Frozen memory m) private {
        Publication storage pub = _publications[resultID];
        if (pub.lost) return;
        bytes32 assignmentID = _results[resultID].assignmentID;
        // Reconciliation checks each frozen member's historical lot in the bounded committee.
        // forge-lint: disable-start(calls-loop)
        bool covered = custody.assignmentSeatCount(assignmentID) != 0
            ? reader.coveredSeat(
                m.id, m.generation, m.raw, custody.assignmentSeat(assignmentID, index).lotID, false
            )
            : reader.stillCovered(
                m.id, m.generation, m.raw, custody.assignmentExposures(assignmentID)[index]
            );
        // forge-lint: disable-end(calls-loop)
        if (!covered) {
            pub.lost = true;
            emit CoverageLostFor(resultID, m.id);
            // The atomic loss (design 3.8 change 2): at the one place `lost` is first set, the adapter invalidates the result in VR. No
            // try/catch: `VR.invalidate` is total for its source, so with enough gas the loss transaction always succeeds, and with too
            // little the whole transaction reverts and can be retried.
            // The sticky lost flag makes this callback occur at most once per result.
            // forge-lint: disable-next-line(calls-loop)
            if (hookCaller != address(0)) IPosAdapter(hookCaller).outputLost(resultID);
        }
    }
}
