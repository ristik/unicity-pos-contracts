// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

// forge-lint: disable-start(unsafe-typecast)
import {VRShared} from "./VRShared.sol";
import {VRC} from "./VRConstants.sol";
import {VRLayout} from "./VRLayout.sol";
import {Quality} from "./Quality.sol";
import {Timing} from "./Pace.sol";
import {
    Binding,
    IdentityView,
    ChangeView,
    ModuleMeta,
    ModuleView,
    FeeSet,
    ConfigView,
    Activation,
    HolderView,
    Member
} from "./VRTypes.sol";

/// @notice Immutable read facet deployed by governance. Unknown selectors continue to the pinned quality facets.
contract VRViews is VRShared {
    fallback() external {
        Quality.forward(0);
    }

    function committee() external view returns (Member[] memory) {
        return _committeeMembers();
    }

    /// @notice The ids of the committee in force, ascending: `committee()` without the binding reads.
    function committeeIds() external view returns (uint64[] memory) {
        return _committeeIds();
    }

    /// @notice The Scheduled ForceRemove changes, ascending change id, with their target ids and `scheduledAt` (at most four). An
    /// election module orders its removal pool by them (design 3.7.3) without copying every pending payload through `change`.
    function scheduledForceRemoves()
        external
        view
        returns (uint64[] memory changeIds, uint64[] memory targets, uint64[] memory scheduledAt)
    {
        VRLayout.VRStorage storage $ = VRLayout.load();
        uint256 n = $.pendingIds.length;
        uint64[] memory ids = new uint64[](n);
        uint256 k = 0;
        for (uint256 i = 0; i < n; ++i) {
            VRLayout.Change storage ch = $.changes[$.pendingIds[i]];
            if (ch.kind == VRC.K_FORCE_REMOVE && ch.state == VRC.CH_SCHEDULED) {
                ids[k++] = $.pendingIds[i];
            }
        }
        changeIds = new uint64[](k);
        targets = new uint64[](k);
        scheduledAt = new uint64[](k);
        for (uint256 i = 0; i < k; ++i) {
            changeIds[i] = ids[i];
            targets[i] = _frId(ids[i]);
            scheduledAt[i] = $.changes[ids[i]].scheduledAt;
        }
    }

    /// @notice An identity's current binding as member words (generation g), or with `staged` its staged binding (generation g + 1):
    /// the id, generation, node and key words and payee an output may carry for it (design 3.1 binding snapshots). Weights and the
    /// exposure digest are zero; everything is zero when there is no such binding.
    function bindingOf(uint64 id, bool staged) external view returns (Member memory m) {
        VRLayout.VRStorage storage $ = VRLayout.load();
        VRLayout.Identity storage idn = $.identities[id];
        bytes32 ref = staged ? idn.stagedRef : idn.currentRef;
        if (idn.generation == 0 || ref == 0) return m;
        VRLayout.BindingRecord storage b = $.bindings[ref];
        m.id = id;
        m.generation = staged ? idn.generation + 1 : idn.generation;
        m.rootNodeWord = b.rootNodeWord;
        m.rootKeyHash = b.rootKeyHash;
        m.evmNodeWord = b.evmNodeWord;
        m.evmKeyHash = b.evmKeyHash;
        m.payee = b.payee;
    }

    function identity(uint64 id) external view returns (IdentityView memory v) {
        VRLayout.VRStorage storage $ = VRLayout.load();
        VRLayout.Identity storage idn = $.identities[id];
        v.owner = idn.owner;
        v.generation = idn.generation;
        v.currentRef = idn.currentRef;
        v.stagedRef = idn.stagedRef;
        v.bindingNonce = idn.bindingNonce;
        v.registrationNonce = $.registrationNonce[idn.owner];
        v.current = binding(idn.currentRef);
        if (idn.stagedRef != 0) v.staged = binding(idn.stagedRef);
        v.endpoints = idn.endpoints;
    }

    function ownerOf(uint64 id) external view returns (address) {
        return VRLayout.load().identities[id].owner;
    }

    function registrationNonce(address owner) external view returns (uint64) {
        return VRLayout.load().registrationNonce[owner];
    }

    /// @notice The write-once binding store (schema FD-16): a captured binding's preimages stay retrievable after any later staging.
    function binding(bytes32 ref) public view returns (Binding memory b) {
        VRLayout.BindingRecord storage s = VRLayout.load().bindings[ref];
        b.rootNodeWord = s.rootNodeWord;
        b.rootKeyHash = s.rootKeyHash;
        b.evmNodeWord = s.evmNodeWord;
        b.evmKeyHash = s.evmKeyHash;
        b.payee = s.payee;
        b.rootNodeID = s.rootNodeID;
        b.rootKey = s.rootKey;
        b.evmNodeID = s.evmNodeID;
        b.evmKey = s.evmKey;
    }

    function change(uint64 changeId) external view returns (ChangeView memory v) {
        VRLayout.VRStorage storage $ = VRLayout.load();
        VRLayout.Change storage c = $.changes[changeId];
        v.kind = c.kind;
        v.state = c.state;
        v.rejectReason = c.rejectReason;
        v.notBeforeProgress = c.notBeforeProgress;
        v.notBeforeTime = c.notBeforeTime;
        v.activeRootEpoch = c.activeRootEpoch;
        v.scheduledAt = c.scheduledAt;
        v.payloadHash = c.payloadHash;
        v.boundTo = c.boundTo;
        v.payload = $.changePayload[changeId];
    }

    /// @notice Changes not Active, Cancelled or Rejected, ascending.
    function pendingChanges() external view returns (uint64[] memory) {
        return VRLayout.load().pendingIds;
    }

    function openOutput() external view returns (bytes32) {
        return VRLayout.load().openOutput;
    }

    function lastAcked() external view returns (bytes32) {
        return VRLayout.load().lastAcked;
    }

    function pendingPair() external view returns (bytes32) {
        return VRLayout.load().pendingPair;
    }

    function health() external view returns (uint8) {
        return VRLayout.load().status.health;
    }

    function activeModule() external view returns (ModuleView memory v) {
        VRLayout.VRStorage storage $ = VRLayout.load();
        v.module = $.activeModule;
        v.codeHash = $.activeModuleCodeHash;
        VRLayout.ModuleCache storage m = $.module;
        v.meta = ModuleMeta(
            m.moduleTag,
            m.capabilities,
            m.maxElectionInterval,
            m.maxElectionSeconds,
            m.gasBounds,
            m.liabilityHolder,
            m.liabilityHolderCodeHash
        );
        v.health = $.status.health;
        v.workPending = $.watch.workPending;
        v.workSince = $.watch.workSince;
        v.workSinceTime = $.clock.workSinceTime;
        v.stallDeadline = uint64(_deadline());
    }

    function config() external view returns (ConfigView memory v) {
        VRLayout.VRStorage storage $ = VRLayout.load();
        v.network = $.network;
        v.governor = $.governor;
        v.nMin = $.committeeLimits.nMin;
        v.nTarget = $.committeeLimits.nTarget;
        v.nMax = $.committeeLimits.nMax;
        v.vMax = $.hookLimits.vMax;
        v.lMax = $.hookLimits.lMax;
        v.rMax = $.hookLimits.rMax;
        v.maxBatch = $.hookLimits.maxBatch;
        v.feesPrevious = FeeSet(
            $.feesPrevious.baseFeeFloor,
            $.feesPrevious.changeDenominator,
            $.feesPrevious.feeCollector
        );
        v.feesCurrent = FeeSet(
            $.feesCurrent.baseFeeFloor, $.feesCurrent.changeDenominator, $.feesCurrent.feeCollector
        );
        v.feesEffectiveBlock = $.feesEffectiveBlock;
        v.delayRounds = VRC.DELAY_ROUNDS;
        v.delaySeconds = VRC.DELAY_SECONDS;
        v.knownRootEpoch = $.status.knownRootEpoch;
        v.epochStartProgress = $.watch.epochStartProgress;
        v.maxGas = $.params.maxGas;
        v.systemGas = $.params.systemGas;
        v.continuityMaxM = $.params.maxM;
        v.continuityDistNum = $.params.distNum;
        v.continuityDistDen = $.params.distDen;
    }

    /// @notice F(N) (schema section 12): the fees of block `n`, read at n - 1's post-state.
    function feesFor(uint64 n) external view returns (FeeSet memory) {
        VRLayout.VRStorage storage $ = VRLayout.load();
        VRLayout.Fees storage f = n >= $.feesEffectiveBlock ? $.feesCurrent : $.feesPrevious;
        return FeeSet(f.baseFeeFloor, f.changeDenominator, f.feeCollector);
    }

    /// @notice The timing record in force, the change that set it (0: genesis) and the first block it applies to. Version 0: no record.
    function parameters()
        external
        view
        returns (Timing memory timing, uint32 version, uint64 changeId, uint64 firstBlock)
    {
        VRLayout.VRStorage storage $ = VRLayout.load();
        return ($.timing, $.parameters.version, $.parameters.changeId, $.parameters.firstBlock);
    }

    function activationCount() external view returns (uint32) {
        return VRLayout.load().status.activationCount;
    }

    function activationAt(uint32 i) external view returns (Activation memory a) {
        VRLayout.Activation storage s = VRLayout.load().activations[i];
        return
            Activation(
                s.ruleId, s.releaseDigest, s.rootEpoch, s.notBeforeUcTime, s.state, s.changeId
            );
    }

    function holderCount() external view returns (uint8) {
        return VRLayout.load().status.holderCount;
    }

    function holderAt(uint8 h) external view returns (HolderView memory) {
        VRLayout.Holder storage s = VRLayout.load().holders[h];
        return HolderView(s.holder, s.holderCodeHash, s.module, s.registeredEpoch);
    }

    function retired(uint8 holder, uint64 id, uint64 generation) external view returns (bool) {
        return VRLayout.load().retired[holder][id][generation];
    }
}

// forge-lint: disable-end(unsafe-typecast)
