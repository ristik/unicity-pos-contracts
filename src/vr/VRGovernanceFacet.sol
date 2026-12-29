// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

// Loops are bounded by the frozen ceilings: 16 committee members, 32 pending changes, 16 bound changes, 64 activations, 8 holders and
// the hook's maxBatch (at most 32 records). Calls into modules are contained steps (design section 3.3), never bubbling.
// forge-lint: disable-start(calls-loop, reentrancy-no-eth, unsafe-typecast)

import {VRViews} from "./VRViews.sol";
import {VRCodec} from "./VRCodec.sol";
import {VRC} from "./VRConstants.sol";
import {VRChanges} from "./VRChanges.sol";
import {Quality, IQuality, IQualityAdapter} from "./Quality.sol";
import {PolicySpec} from "../p85/quality/QualityTypes.sol";
import {VRLayout} from "./VRLayout.sol";
import {VRShared} from "./VRShared.sol";
import {
    Registration,
    Binding,
    IdentityView,
    ChangeView,
    ModuleMeta,
    ModuleView,
    FeeSet,
    ConfigView,
    Activation,
    HolderView,
    IVRRecordSource,
    IElectionModule,
    IVRSteps
} from "./VRTypes.sol";
import {KeyLib} from "../p85/KeyLib.sol";

/// @title VRGovernanceFacet
/// @notice The ValidatorRegistry's governance queue, identity registry and views (design sections 3.1, 3.5), run by DELEGATECALL from
/// VR's fallback: VR's storage, VR's lock, VR's address in every digest. A direct call to this account touches only its own empty
/// storage and is refused for every mutator.
contract VRGovernanceFacet is VRShared {
    address internal immutable SELF;

    function moduleContext(bytes32 origin, uint64 p, uint64 t)
        external
        view
        onlySelf
        returns (bytes memory)
    {
        return VRCodec.encodeContext(_context(origin, p, t));
    }

    address public immutable VIEWS;
    bytes32 private immutable VIEWS_HASH;

    fallback() external onlyDelegated {
        address target = VIEWS;
        require(target.codehash == VIEWS_HASH);
        // forge-lint: disable-next-line(controlled-delegatecall)
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            calldatacopy(ptr, 0, calldatasize())
            let ok := delegatecall(gas(), target, ptr, calldatasize(), 0, 0)
            returndatacopy(ptr, 0, returndatasize())
            if iszero(ok) { revert(ptr, returndatasize()) }
            return(ptr, returndatasize())
        }
    }

    constructor() {
        SELF = address(this);
        address target = address(new VRViews());
        VIEWS = target;
        VIEWS_HASH = target.codehash;
    }

    modifier onlyDelegated() {
        if (address(this) == SELF) revert NotSelf();
        _;
    }

    /// @notice Queues a change (governor only). Structural checks only (design 3.5.3); SetModule also reads and caps the module's
    /// metadata with bounded staticcalls and caches it.
    function queue(uint8 kind, bytes calldata payload)
        external
        onlyDelegated
        locked
        returns (uint64 id)
    {
        VRLayout.VRStorage storage $ = VRLayout.load();
        if (msg.sender != $.governor) revert NotGovernor();
        IVRRecordSource seal = IVRRecordSource(VRC.SEAL_REGISTRY);
        uint64 t = seal.ucTime();
        VRChanges.Env memory env = VRChanges.Env({
            knownRootEpoch: $.status.knownRootEpoch,
            ucTime: t,
            pending: $.pending.pendingCount,
            pendingParameters: _pending(VRC.K_SET_PARAMETERS),
            parametersVersion: $.parameters.version,
            stakeValuesPending: _pending(VRC.K_SET_STAKE_VALUES) != 0,
            bondUnit: _bondUnit(),
            pendingForce: $.pending.pendingForce,
            removalPending: kind == VRC.K_FORCE_REMOVE && _removalPending(keccak256(payload)),
            committee: _committeeIds(),
            maxGas: $.params.maxGas,
            systemGas: $.params.systemGas
        });
        uint8 code = VRChanges.check(kind, payload, env);
        if (code != 0) revert QueueRefused(code);
        if (Quality.enabled() && kind == VRC.K_COMMITTEE_LIMITS && VRChanges.field(payload, 0) < 4)
        {
            revert QueueRefused(VRChanges.RANGE);
        }
        if (kind == VRC.K_SET_MODULE) {
            (uint8 me, VRLayout.ModuleCache memory meta) = _readModule(
                address(uint160(VRChanges.field(payload, 0))), bytes32(VRChanges.field(payload, 1))
            );
            if (me != 0) revert QueueRefused(me);
            if (!_matchesBondUnit(meta)) revert QueueRefused(VRChanges.BAD_METADATA);
            $.changeModule[$.counters.nextChangeId] = meta;
            $.changeEmergency[$.counters.nextChangeId] =
                VRLayout.ElectionClock(meta.maxElectionInterval, meta.maxElectionSeconds, 0);
        } else if (kind == VRC.K_SCHEDULE_ACTIVATION) {
            if (
                uint256($.status.activationCount) + $.pending.pendingSchedules
                    >= VRC.MAX_ACTIVATIONS
            ) revert QueueRefused(VRChanges.TOO_MANY_ACTIVATIONS);
            ++$.pending.pendingSchedules;
        }
        uint64 p = seal.progress();
        id = $.counters.nextChangeId;
        $.counters.nextChangeId = id + 1;
        VRLayout.Change storage ch = $.changes[id];
        ch.kind = kind;
        ch.state = VRC.CH_QUEUED;
        ch.notBeforeProgress = p + VRC.DELAY_ROUNDS;
        ch.notBeforeTime = t + VRC.DELAY_SECONDS;
        ch.payloadHash = keccak256(payload);
        ch.payloadLength = uint32(payload.length);
        $.changePayload[id] = payload;
        $.changeScope[id] = VRChanges.scope(kind, payload);
        $.pendingIds.push(id);
        ++$.pending.pendingCount;
        if (kind == VRC.K_FORCE_REMOVE) ++$.pending.pendingForce;
        emit ChangeQueued(id, kind, ch.payloadHash, ch.notBeforeProgress, ch.notBeforeTime);
    }

    /// @dev Whether a ForceRemove with this payload is Queued, Scheduled or Bound. An election binds every scheduled removal of a member
    /// that it leaves out, and the root accepts only one removal of a member in a result.
    function _removalPending(bytes32 payloadHash) private view returns (bool) {
        VRLayout.VRStorage storage $ = VRLayout.load();
        uint256 n = $.pendingIds.length;
        for (uint256 i = 0; i < n; ++i) {
            VRLayout.Change storage ch = $.changes[$.pendingIds[i]];
            if (ch.kind == VRC.K_FORCE_REMOVE && ch.payloadHash == payloadHash) return true;
        }
        return false;
    }

    function _pending(uint8 kind_) private view returns (uint256 count) {
        VRLayout.VRStorage storage $ = VRLayout.load();
        uint256 n = $.pendingIds.length;
        for (uint256 i = 0; i < n; ++i) {
            if ($.changes[$.pendingIds[i]].kind == kind_) ++count;
        }
    }

    function _bondUnit() private view returns (uint128) {
        PolicySpec storage p = Quality.state().spec;
        return p.maxVotingStake == type(uint128).max ? 0 : p.bondUnit;
    }

    /// @notice Cancels a Queued or Scheduled change (governor only); never once Bound.
    function cancel(uint64 changeId) external onlyDelegated locked {
        VRLayout.VRStorage storage $ = VRLayout.load();
        if (msg.sender != $.governor) revert NotGovernor();
        uint8 s = $.changes[changeId].state;
        if (s != VRC.CH_QUEUED && s != VRC.CH_SCHEDULED) revert NotCancellable();
        _terminate(changeId, VRC.CH_CANCELLED, 0);
        _settleWork();
        emit ChangeCancelled(changeId);
    }

    /// @notice Executes a Queued change after both delays (anyone). A ModuleAction executes into the active module through a contained
    /// `onGovernance` (Active, or Rejected with ActionFailed or NotActive); every other kind becomes Scheduled.
    function execute(uint64 changeId) external onlyDelegated locked {
        VRLayout.VRStorage storage $ = VRLayout.load();
        VRLayout.Change storage ch = $.changes[changeId];
        if (ch.state != VRC.CH_QUEUED) revert PreconditionFailed();
        if ($.status.health == VRC.INCONSISTENT) revert Inconsistent();
        IVRRecordSource seal = IVRRecordSource(VRC.SEAL_REGISTRY);
        uint64 p = seal.progress();
        uint64 t = seal.ucTime();
        if (p < ch.notBeforeProgress || t < ch.notBeforeTime) {
            revert DelayNotElapsed();
        }
        if (ch.kind == VRC.K_SET_PARAMETERS) {
            // The latest record ever scheduled wins, whatever the order of the calls. An earlier one never comes back, also when the
            // latest was cancelled. A bound one ends by its own verdict.
            uint64 latest = $.pending.parameters;
            if (changeId < latest) {
                _supersede(changeId);
                return;
            }
            if ($.changes[latest].state == VRC.CH_SCHEDULED) _supersede(latest);
            $.pending.parameters = changeId;
        } else if (ch.kind == VRC.K_SET_STAKE_VALUES) {
            // The change can be tried again when more members hold the minimum. The roots judge the committee of the result.
            uint256 minimum = VRChanges.field($.changePayload[changeId], 0);
            // forge-lint: disable-next-line(unsafe-typecast)
            if (!IQuality(address(this)).enoughHold(uint128(minimum))) revert PreconditionFailed();
        }
        if (ch.kind != VRC.K_MODULE_ACTION) {
            ch.state = VRC.CH_SCHEDULED;
            ch.scheduledAt = p;
            if (ch.kind == VRC.K_FORCE_REMOVE) $.scheduledTime[changeId] = t;
            else if (ch.kind != VRC.K_SET_PARAMETERS) _noteWork(p, t);
            emit ChangeScheduled(changeId, p);
            return; // `locked` clears the lock on this path too
        }
        bytes memory payload = $.changePayload[changeId];
        address target = address(uint160(VRChanges.field(payload, 0)));
        if (target != $.activeModule) {
            _terminate(changeId, VRC.CH_REJECTED, VRC.R_NOT_ACTIVE);
            emit ModuleActionExecuted(changeId, VRC.CH_REJECTED);
            return;
        }
        uint256 cap = _cap($.module, G_GOV, CAP_GOV);
        bytes memory data =
            abi.encodeCall(IElectionModule.onGovernance, (VRChanges.dynField(payload, 1)));
        (bool ok, bool short) = _contained(
            STEP_GOVERNANCE,
            _inner(cap) + VOID_VR_GAS,
            abi.encodeCall(IVRSteps.stepVoid, (target, cap, data))
        );
        if (short) revert BudgetShort(STEP_GOVERNANCE);
        if (ok) {
            _terminate(changeId, VRC.CH_ACTIVE, 0);
            $.watch.actionWork = true;
            _noteWork(p, t);
        } else {
            // a fully funded contained step that failed: the action is Rejected and the module Faulted (design 3.3.1 outcome classes)
            _terminate(changeId, VRC.CH_REJECTED, VRC.R_ACTION_FAILED);
            _fault(STEP_GOVERNANCE);
        }
        emit ModuleActionExecuted(changeId, $.changes[changeId].state);
    }

    function _digest(bytes32 domain, uint64 id, Registration calldata r)
        private
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                domain,
                VRLayout.load().network,
                block.chainid,
                address(this),
                msg.sender,
                uint256(id),
                keccak256(bytes(r.rootNodeID)),
                keccak256(r.rootKey),
                keccak256(bytes(r.evmNodeID)),
                keccak256(r.evmKey),
                r.payee,
                uint256(r.nonce)
            )
        );
    }

    /// @notice Registers a new identity. Both keys prove possession over the registration digest; key hashes are tombstoned for good.
    function register(Registration calldata r, bytes calldata rootPoP, bytes calldata evmPoP)
        external
        onlyDelegated
        locked
        returns (uint64 id)
    {
        VRLayout.VRStorage storage $ = VRLayout.load();
        if ($.standing.registry != address(0)) revert StandingConsentRequired();
        uint8 e = _shape(r.rootNodeID, r.rootKey, r.evmNodeID, r.evmKey, r.payee);
        if (e != 0) revert RegistrationRefused(e);
        if (r.nonce != $.registrationNonce[msg.sender]) revert RegistrationRefused(REG_NONCE);
        id = $.counters.identityCount + 1;
        e = _claim(id, r);
        if (e != 0) revert RegistrationRefused(e);
        bytes32 digest = _digest(VRC.REGISTER_DOMAIN, 0, r);
        if (!KeyLib.verify(r.rootKey, digest, rootPoP) || !KeyLib.verify(r.evmKey, digest, evmPoP))
        {
            revert RegistrationRefused(REG_BAD_POP);
        }
        $.registrationNonce[msg.sender] = r.nonce + 1;
        $.counters.identityCount = id;
        VRLayout.Identity storage idn = $.identities[id];
        idn.owner = msg.sender;
        idn.generation = 1;
        idn.currentRef = _storeBinding(r.rootNodeID, r.rootKey, r.evmNodeID, r.evmKey, r.payee);
        if (Quality.state().policy != address(0)) IQuality(address(this)).refreshOffer(id);
        emit Registered(id, msg.sender, idn.currentRef);
    }

    /// @notice Stages a binding replacement (owner only), effective at the boundary of the next output that captures it. A replacement
    /// proposal overwrites the staged binding; keys may be reused only by the same identity in the same role.
    function proposeBinding(
        uint64 id,
        Registration calldata r,
        bytes calldata rootPoP,
        bytes calldata evmPoP
    ) external onlyDelegated locked {
        VRLayout.VRStorage storage $ = VRLayout.load();
        if ($.standing.registry != address(0)) revert StandingConsentRequired();
        VRLayout.Identity storage idn = $.identities[id];
        if (idn.owner != msg.sender || idn.generation == 0) revert NotOwner();
        uint8 e = _shape(r.rootNodeID, r.rootKey, r.evmNodeID, r.evmKey, r.payee);
        if (e != 0) revert RegistrationRefused(e);
        if (r.nonce != idn.bindingNonce) revert RegistrationRefused(REG_NONCE);
        e = _claim(id, r);
        if (e != 0) revert RegistrationRefused(e);
        bytes32 ref = _ref(
            keccak256(bytes(r.rootNodeID)),
            keccak256(r.rootKey),
            keccak256(bytes(r.evmNodeID)),
            keccak256(r.evmKey),
            r.payee
        );
        if (ref == idn.currentRef) revert RegistrationRefused(REG_UNCHANGED);
        bytes32 digest = _digest(VRC.BINDING_DOMAIN, id, r);
        if (!KeyLib.verify(r.rootKey, digest, rootPoP) || !KeyLib.verify(r.evmKey, digest, evmPoP))
        {
            revert RegistrationRefused(REG_BAD_POP);
        }
        idn.bindingNonce = r.nonce + 1;
        _storeBinding(r.rootNodeID, r.rootKey, r.evmNodeID, r.evmKey, r.payee);
        idn.stagedRef = ref;
        if (Quality.state().policy != address(0)) IQuality(address(this)).refreshOffer(id);
        emit BindingProposed(id, r.nonce, ref);
    }

    /// @notice Advisory endpoints (owner only); never consensus input.
    function setEndpoints(uint64 id, bytes calldata multiaddrs) external onlyDelegated locked {
        VRLayout.Identity storage idn = VRLayout.load().identities[id];
        if (idn.owner != msg.sender || idn.generation == 0) revert NotOwner();
        if (multiaddrs.length > ENDPOINTS_MAX) revert EndpointsTooLong();
        idn.endpoints = multiaddrs;
        emit EndpointsSet(id);
    }
}
