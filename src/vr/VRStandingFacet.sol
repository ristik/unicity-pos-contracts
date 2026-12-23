// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {IEvidence} from "../p85/IP85.sol";
import {KeyLib} from "../p85/KeyLib.sol";
import {StandingConsent} from "./StandingConsent.sol";
import {IQuality, Quality} from "./Quality.sol";
import {VRLayout} from "./VRLayout.sol";
import {VRShared} from "./VRShared.sol";
import {Registration} from "./VRTypes.sol";

contract VRStandingFacet is VRShared {
    address private immutable SELF = address(this);

    error StandingDisabled();
    error WrongCustodyGeneration();
    error WrongOfferVersion();

    event StandingIdAllocated(
        address indexed owner, uint64 indexed allocationNonce, uint64 indexed id
    );
    event StandingBindingOffered(uint64 indexed id, uint64 indexed version, bytes32 digest);
    event StandingBindingPaused(uint64 indexed id, uint64 indexed version);

    modifier standingEnabled() {
        if (address(this) == SELF || VRLayout.load().standing.registry != address(this)) {
            revert StandingDisabled();
        }
        _;
    }

    /// Allocating an ID claims no keys and does not create an eligible binding.
    function allocateStandingId(uint64 allocationNonce)
        external
        standingEnabled
        locked
        returns (uint64 id)
    {
        VRLayout.VRStorage storage $ = VRLayout.load();
        id = $.allocated[msg.sender][allocationNonce];
        if (id != 0) return id;
        if (allocationNonce != $.registrationNonce[msg.sender]) {
            revert RegistrationRefused(REG_NONCE);
        }
        id = ++$.counters.identityCount;
        $.allocated[msg.sender][allocationNonce] = id;
        $.registrationNonce[msg.sender] = allocationNonce + 1;
        $.identities[id].owner = msg.sender;
        emit StandingIdAllocated(msg.sender, allocationNonce, id);
    }

    function offerStandingBinding(
        uint64 id,
        uint64 custodyGeneration,
        Registration calldata r,
        StandingConsent.Proofs calldata proofs
    ) external standingEnabled locked {
        VRLayout.VRStorage storage $ = VRLayout.load();
        VRLayout.Identity storage identity = $.identities[id];
        VRLayout.ConsentState storage state = $.consent[id];
        if (identity.owner != msg.sender) revert NotOwner();
        address evidence = Quality.state().evidence;
        if (evidence != address(0) && IEvidence(evidence).excluded(id)) revert WrongOfferVersion();
        if ((custodyGeneration == 0) != ($.standing.custody == address(0))) {
            revert WrongCustodyGeneration();
        }
        if (r.nonce != state.nonce) revert RegistrationRefused(REG_NONCE);

        uint8 action = StandingConsent.ENROLL;
        if (state.version != 0) {
            uint64 previousGeneration = $.offers[id][state.version].custodyGeneration;
            if (custodyGeneration < previousGeneration) revert WrongCustodyGeneration();
            action = state.firstEligible > state.version || custodyGeneration != previousGeneration
                ? StandingConsent.RESUME
                : StandingConsent.REPLACE;
        }
        uint64 version = state.version + 1;
        bytes32 digest = StandingConsent.digest(
            $.standing,
            StandingConsent.Offer(msg.sender, id, custodyGeneration, version, r.nonce, action),
            r
        );
        uint8 errorCode = _shape(r.rootNodeID, r.rootKey, r.evmNodeID, r.evmKey, r.payee);
        if (errorCode != 0) revert RegistrationRefused(errorCode);
        if (!StandingConsent.verify(digest, r, proofs)) revert RegistrationRefused(REG_BAD_POP);
        errorCode = _claimStanding(id, r);
        if (errorCode != 0) revert RegistrationRefused(errorCode);
        bytes32 ref = _storeBinding(r.rootNodeID, r.rootKey, r.evmNodeID, r.evmKey, r.payee);

        if (identity.generation == 0) {
            identity.generation = 1;
            identity.currentRef = ref;
            state.current = version;
            state.firstEligible = version;
            emit Registered(id, msg.sender, ref);
        } else {
            identity.stagedRef = ref;
            state.staged = version;
            if (action == StandingConsent.RESUME) state.firstEligible = version;
            emit BindingProposed(id, r.nonce, ref);
        }
        state.version = version;
        state.nonce = r.nonce + 1;
        $.offers[id][version] = VRLayout.ConsentOffer(ref, digest, custodyGeneration);
        if (Quality.state().policy != address(0)) IQuality(address(this)).refreshOffer(id);
        emit StandingBindingOffered(id, version, digest);
    }

    /// An owner pauses the latest offer by transaction. A duty key can pause
    /// its own current or staged offer with the next identity action nonce.
    function pauseStandingBinding(uint64 id, uint64 version, bytes calldata signature)
        external
        standingEnabled
        locked
    {
        VRLayout.VRStorage storage $ = VRLayout.load();
        VRLayout.Identity storage identity = $.identities[id];
        VRLayout.ConsentState storage state = $.consent[id];
        if (
            version == 0 || version < state.firstEligible
                || (version != state.current && version != state.staged)
        ) revert WrongOfferVersion();
        if (msg.sender == identity.owner) {
            if (version != state.version) revert WrongOfferVersion();
        } else {
            VRLayout.ConsentOffer storage prior = $.offers[id][version];
            VRLayout.BindingRecord storage b = $.bindings[prior.bindingRef];
            bytes32 message = StandingConsent.digest(
                $.standing,
                StandingConsent.Offer(
                    identity.owner,
                    id,
                    prior.custodyGeneration,
                    version,
                    state.nonce,
                    StandingConsent.PAUSE
                ),
                Registration(b.rootNodeID, b.rootKey, b.evmNodeID, b.evmKey, b.payee, state.nonce)
            );
            address signer = KeyLib.recover(message, signature);
            if (
                signer == address(0)
                    || (signer != KeyLib.toAddress(b.rootKey)
                        && signer != KeyLib.toAddress(b.evmKey))
            ) {
                revert RegistrationRefused(REG_BAD_POP);
            }
        }

        state.firstEligible = version + 1;
        ++state.nonce;
        if (version == state.staged) {
            state.staged = 0;
            identity.stagedRef = 0;
        }
        if (Quality.state().policy != address(0)) IQuality(address(this)).refreshOffer(id);
        emit StandingBindingPaused(id, version);
    }

    function standingState(uint64 id)
        external
        view
        standingEnabled
        returns (VRLayout.ConsentState memory)
    {
        return VRLayout.load().consent[id];
    }

    function standingOffer(uint64 id, uint64 version)
        external
        view
        standingEnabled
        returns (VRLayout.ConsentOffer memory)
    {
        return VRLayout.load().offers[id][version];
    }

    function liveStandingConsent(
        uint64 id,
        uint64 custodyGeneration,
        bytes32 bindingRef,
        bool staged
    ) external view standingEnabled returns (uint64 version, bytes32 digest) {
        version = _liveStanding(id, custodyGeneration, bindingRef, staged);
        digest = VRLayout.load().offers[id][version].digest;
    }

    function admitsCustody(uint64 id, address owner, bytes32 rootKeyHash)
        external
        view
        standingEnabled
        returns (bool)
    {
        VRLayout.VRStorage storage $ = VRLayout.load();
        if (msg.sender != $.standing.custody || $.identities[id].owner != owner) return false;
        VRLayout.ConsentState storage state = $.consent[id];
        VRLayout.ConsentOffer storage o = $.offers[id][state.version];
        return state.version >= state.firstEligible && o.custodyGeneration == 1
            && $.bindings[o.bindingRef].rootKeyHash == rootKeyHash;
    }

    function cancelStandingLifetime(uint64 id) external standingEnabled locked {
        VRLayout.VRStorage storage $ = VRLayout.load();
        address caller = $.standing.custody == address(0) ? $.activeModule : $.standing.custody;
        if (msg.sender != caller) revert NotSource();
        _cancelStanding(id);
        if (Quality.state().policy != address(0)) IQuality(address(this)).refreshOffer(id);
    }

    function transferStandingOwner(uint64 id, address currentOwner, address newOwner)
        external
        standingEnabled
        locked
    {
        VRLayout.VRStorage storage $ = VRLayout.load();
        if (msg.sender != $.standing.custody) revert NotSource();
        if ($.identities[id].owner != currentOwner || newOwner == address(0)) revert NotOwner();
        _cancelStanding(id);
        if (Quality.state().policy != address(0)) IQuality(address(this)).refreshOffer(id);
        $.identities[id].owner = newOwner;
    }
}
