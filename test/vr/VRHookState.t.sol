// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import {VRGovernanceFacet} from "../../src/vr/VRGovernanceFacet.sol";

import {PoaBase} from "./poa/PoaBase.sol";
import {console2} from "forge-std/console2.sol";
import {NodeIdText} from "./NodeIdText.sol";
import {MockSeal, MockModule, MockModuleFloors, MockCustody} from "./VRMocks.sol";
import {ValidatorRegistry} from "../../src/vr/ValidatorRegistry.sol";
import {VRC} from "../../src/vr/VRConstants.sol";
import {VRLayout} from "../../src/vr/VRLayout.sol";
import {StandingConsent} from "../../src/vr/StandingConsent.sol";
import {VRStandingFacet} from "../../src/vr/VRStandingFacet.sol";
import {VRRecord, IVR, Member, Registration, IdentityView} from "../../src/vr/VRTypes.sol";
import {PoaElection} from "../../src/vr/poa/PoaElection.sol";
import {PoaComposerEngine} from "../../src/vr/poa/PoaComposer.sol";

/// @notice Generates the VR states the ureth hook test runs (design section 11, VT-02: "a ureth hook test running VR bytecode"; the
/// completion gate before the VR code hash is pinned). Every scenario deploys the real VR core and its three facets, the real PoA
/// module and composer, and the test modules at fixed genesis addresses on chain id 1337, sets the scenario up, then plays one EVM
/// block's hooks exactly as ureth calls them: `applyRootRecords(min(H, available))` and `elect(origin)` from SYSTEM_CALLER, with the
/// block's records, progress and UC time. The pre and post states are raw `vm.dumpState` output; `tools/vr_hook_state.py` folds them
/// into `test/vr/fixtures/vr-hook.json`, which ureth (`crates/unicity/execution/tests/vr_hook.rs`) loads into its genesis, runs through
/// its real block path against the real SealRegistry, and compares slot for slot.
///
///     rm -rf test/vr/fixtures/vr-hook-raw && mkdir -p test/vr/fixtures/vr-hook-raw
///     VR_WRITE_HOOK_STATE=test/vr/fixtures/vr-hook-raw forge test --match-contract VRHookStateTest
///     python3 tools/vr_hook_state.py test/vr/fixtures/vr-hook-raw test/vr/fixtures/vr-hook.json
///
/// The PoS-capable build (VT-04b; caps 16.0/1.5/2.5 M, H = 16) is the same generator under VR_BUILD=pos, into its own fixture:
///
///     rm -rf test/vr/fixtures/vr-hook-pos-raw && mkdir -p test/vr/fixtures/vr-hook-pos-raw
///     VR_BUILD=pos VR_WRITE_HOOK_STATE=test/vr/fixtures/vr-hook-pos-raw forge test --match-contract VRHookStateTest
///     python3 tools/vr_hook_state.py test/vr/fixtures/vr-hook-pos-raw test/vr/fixtures/vr-hook-pos.json --pos
///
/// The standing-consent variant of the PoS-capable build (VR_STANDING=1, valid only with VR_BUILD=pos) deploys every scenario's genesis
/// with standing consent, as a real standing generation does (`script/VRGenesis.s.sol` `_standingGenesis`): VRStandingFacet at 0xff..0a,
/// so VR's runtime carries its address and code hash as immutables; a StandingConsent.Deployment with a nonzero custody (MockCustody at
/// 0xc0de8, the custody stand-in) and election (0xc0de9); and per-identity genesis proofs signed by real owner, root and EVM keys whose
/// node IDs are the canonical peer IDs of their own keys. Registrations and binding replacements go through the standing facet. It adds
/// the standing-only scenarios (`standing-*`), into its own fixture:
///
///     rm -rf test/vr/fixtures/vr-hook-pos-standing-raw && mkdir -p test/vr/fixtures/vr-hook-pos-standing-raw
///     VR_BUILD=pos VR_STANDING=1 VR_WRITE_HOOK_STATE=test/vr/fixtures/vr-hook-pos-standing-raw forge test --match-contract VRHookStateTest
///     python3 tools/vr_hook_state.py test/vr/fixtures/vr-hook-pos-standing-raw test/vr/fixtures/vr-hook-pos-standing.json --pos --standing
///
/// The SealRegistry here is the record-source stand-in (MockSeal); in ureth it is the real registry, whose `recordAt`, `recordCount`,
/// `progress` and `ucTime` must hand VR the same records and clock. ureth's block imports the whole log; records a scenario pushed and
/// applied before the block (an Ack delivered a block before its Boundary) are imported too and VR's cursor already covers them.
///
/// A scenario may also carry public transactions that follow the hooks in the same block (`_publicTx`); forge runs them as calls and
/// ureth as signed transactions, and the state after the hooks alone is dumped as well.
contract VRHookStateTest is PoaBase {
    // ---- genesis addresses (VT-14 default; owner-questions.md "VT-02 ureth hook") ----
    address internal constant GOV_FACET_ADDR = address(uint160((uint256(0xff) << 152) | 0x04));
    address internal constant REPAIR_FACET_ADDR = address(uint160((uint256(0xff) << 152) | 0x05));
    address internal constant RECORDS_FACET_ADDR = address(uint160((uint256(0xff) << 152) | 0x06));
    address internal constant POA_ADDR = address(uint160((uint256(0xff) << 152) | 0x07));
    address internal constant COMPOSER_ADDR = address(uint160((uint256(0xff) << 152) | 0x08));
    // ---- test-only accounts ----
    address internal constant POA_NEXT_ADDR = address(uint160(0xc0de7));
    address internal constant MOCK_ADDR = address(uint160(0xc0de1));
    address internal constant MOCK_NEXT_ADDR = address(uint160(0xc0de2));
    address internal constant HOLDER_ADDR = address(uint160(0xc0de3));
    address internal constant HOLDER_NEXT_ADDR = address(uint160(0xc0de4));
    address internal constant GOVERNOR_NEXT_ADDR = address(uint160(0xc0de5));
    address internal constant DRIVER_ADDR = address(uint160(0xc0de6));
    // ---- the standing-consent variant (VR_STANDING=1) ----
    /// @dev The standing facet's genesis address (script/VRGenesis.s.sol STANDING_FACET).
    address internal constant STANDING_FACET_ADDR = address(uint160((uint256(0xff) << 152) | 0x0a));
    /// @dev The custody stand-in (MockCustody) and the election address the standing deployment names (no code: VR never calls it).
    address internal constant CUSTODY_ADDR = address(uint160(0xc0de8));
    /// @dev A third module (standing-foreign-*: the switch between two modules neither of which is the custody's).
    address internal constant MOCK_THIRD_ADDR = address(uint160(0xc0dea));
    address internal constant ELECTION_ADDR = address(uint160(0xc0de9));
    uint64 internal constant ROOT_NETWORK = 3;
    bytes32 internal constant ROOT_GENESIS = keccak256("unicity.vr.hook-state.root-genesis");
    /// @dev Genesis owner i (id i) signs with key OWNER_SEED + i: the standing genesis needs the owner's signature.
    uint256 internal constant OWNER_SEED = 0x5000;

    uint64 internal constant CHAIN_ID = 1337;
    /// @dev The identity of the root origin the ureth test block carries (`RootInputV2::origin_identity` of `input(1, 1, genesis)`);
    /// the Rust test asserts it.
    bytes32 internal constant ORIGIN =
        0xe2985dec0bf560e5d8ab34d7a83d35304a315be39bb95bd6d56d7bf4a66b9990;
    /// @dev The ureth block's number (its first block over the genesis).
    uint256 internal constant BLOCK_NUMBER = 1;

    // MockModule behaviours and steps (VRMocks.sol)
    uint8 internal constant M_REVERT = 1;
    uint8 internal constant M_BURN = 2;
    uint8 internal constant M_MALFORMED = 3;
    uint8 internal constant M_HUGE = 4;
    uint8 internal constant M_REENTER = 5;
    uint8 internal constant M_REENTER_BUBBLE = 6;
    uint8 internal constant M_GRIEF = 7;
    uint8 internal constant M_WRITE_THEN_REVERT = 8;
    uint8 internal constant M_RETURN_WORD = 10;
    uint8 internal constant S_ELECT = 1;
    uint8 internal constant S_OUTPUT = 2;
    uint8 internal constant S_RECORDS = 3;
    uint8 internal constant S_RESOLVED = 4;
    uint8 internal constant S_ATTACH = 5;

    uint8 internal constant M_OVERSIZE = 11;
    uint8 internal constant S_DETACH = 6;
    uint8 internal constant S_ADOPT = 8;

    /// @dev VR's immutable per-call caps of the build under test (src/vr/VRShared.sol, or the PoS-capable build's with VR_BUILD=pos,
    /// src/vr/pos/build/VRSharedPos.sol): a module at these bounds is the most VR accepts. Set by `_configure`.
    uint64 internal CAP_ELECT = 4_000_000;
    uint64 internal CAP_OUTPUT = 1_000_000;
    uint64 internal CAP_RECORD = 1_500_000;
    uint64 internal CAP_RESOLVED = 500_000;
    uint64 internal CAP_ATTACH = 3_000_000;
    uint64 internal CAP_DETACH = 500_000;
    uint64 internal CAP_GOV = 1_000_000;
    uint64 internal CAP_ADOPT = 1_000_000;

    /// @dev H, the records the hook applies per call: 32 for the PoA build, 16 for the PoS-capable build (VT-04b, astra's caps ruling;
    /// the number of the largest batch scenarios). `VR_HOOK_H` overrides it for a measurement at another H.
    uint32 internal H;
    bool internal isPos;
    /// @dev VR_STANDING=1: every genesis with standing consent (the PoS-capable build only).
    bool internal isStanding;

    struct PublicTx {
        address to;
        bytes data;
        uint64 gasLimit; // the ureth transaction's limit; forge forwards it less the intrinsic cost
        bool success;
    }

    string internal _name;
    uint32 internal _h;
    PublicTx[] internal _txs;

    // =============================================================================================
    // the harness
    // =============================================================================================

    function _dir() internal view returns (string memory) {
        return vm.envOr("VR_WRITE_HOOK_STATE", string(""));
    }

    /// @dev The fixed-address deployment every scenario shares: the facets, the composer and the test module. Their runtimes are
    /// identical across scenarios (the facets' and the module's immutables are their own and VR's addresses).
    function _configure() internal {
        isPos = keccak256(bytes(vm.envOr("VR_BUILD", string("")))) == keccak256("pos");
        isStanding = vm.envOr("VR_STANDING", uint256(0)) == 1;
        // VR_STANDING=1 without VR_BUILD=pos: the PoA build with a standing custody (the PoA -> hybrid -> PoS path), run as tests only
        // (the standing fixture is the PoS build's)
        H = uint32(vm.envOr("VR_HOOK_H", isPos ? uint256(16) : uint256(32)));
        require(H >= 3 && H <= 32, "H is 3..32");
        if (isPos) {
            CAP_ELECT = 16_000_000;
            CAP_OUTPUT = 1_500_000;
            CAP_RECORD = 2_500_000;
        } else {
            CAP_ELECT = 4_000_000;
            CAP_OUTPUT = 1_000_000;
            CAP_RECORD = 1_500_000;
        }
        CAP_RESOLVED = 500_000;
        CAP_ATTACH = 3_000_000;
        CAP_DETACH = 500_000;
        CAP_GOV = 1_000_000;
        CAP_ADOPT = 1_000_000;
        genesisMaxBatch = H;
    }

    function _facet(string memory poaName, string memory posName, address where) internal {
        deployCodeTo(
            isPos
                ? string.concat(posName, ".sol:", posName)
                : string.concat(poaName, ".sol:", poaName),
            where
        );
    }

    function _begin(string memory name) internal {
        _name = name;
        _configure();
        vm.chainId(CHAIN_ID);
        _facet("VRGovernanceFacet", "VRGovernanceFacetPos", GOV_FACET_ADDR);
        _facet("VRRepairFacet", "VRRepairFacetPos", REPAIR_FACET_ADDR);
        _facet("VRRecordsFacet", "VRRecordsFacetPos", RECORDS_FACET_ADDR);
        govFacet = GOV_FACET_ADDR;
        repairFacet = REPAIR_FACET_ADDR;
        recordsFacet = RECORDS_FACET_ADDR;
        deployCodeTo("PoaComposer.sol:PoaComposerEngine", COMPOSER_ADDR);
        engine = PoaComposerEngine(COMPOSER_ADDR);
        // the standing fixture's module has a grief floor per callback (standing-ready-boundary); the other fixtures keep MockModule
        deployCodeTo(
            isStanding ? "VRMocks.sol:MockModuleFloors" : "VRMocks.sol:MockModule",
            abi.encode(keccak256("unicity.vr.mock-module")),
            MOCK_ADDR
        );
        module = MockModule(MOCK_ADDR);
        governor = address(this);
        if (isStanding) {
            deployCodeTo("VRStandingFacet.sol:VRStandingFacet", STANDING_FACET_ADDR);
            deployCodeTo("VRMocks.sol:MockCustody", CUSTODY_ADDR);
            custody = MockCustody(CUSTODY_ADDR);
        }
    }

    /// @dev A PoA generation (PoaBase's, at the genesis addresses): ids 1..n with unit raw weights, the real PoaElection at POA_ADDR.
    function _poaGenesis(uint256 n, uint32 nMin, uint32 nTarget, uint32 nMax) internal {
        MockSeal s = new MockSeal();
        vm.etch(VRC.SEAL_REGISTRY, address(s).code);
        seal = MockSeal(VRC.SEAL_REGISTRY);
        seal.setClock(progress, ucTime);
        deployCodeTo(
            "PoaElection.sol:PoaElection",
            abi.encode(VR_ADDR, COMPOSER_ADDR, _seq(1, uint64(n))),
            POA_ADDR
        );
        poa = PoaElection(POA_ADDR);
        ValidatorRegistry.Genesis memory g = _genesis(n, nMin, nTarget, nMax);
        g.module = POA_ADDR;
        g.moduleCodeHash = POA_ADDR.codehash;
        g.maxM = contMaxM;
        g.distNum = contDistNum;
        g.distDen = contDistDen;
        // PoA reads standing consent at custody generation 0: a standing PoA generation has no custody (script/VRGenesis.s.sol)
        if (isStanding) _deployStanding(g, address(0), address(0));
        else _deploy(g);
    }

    /// @dev A generation whose active module is the configurable MockModule at MOCK_ADDR.
    function _mockGenesis(uint256 n, uint32 nMin, uint32 nTarget, uint32 nMax) internal {
        if (!isStanding) {
            _setUpVR(n, nMin, nTarget, nMax);
            return;
        }
        MockSeal s = new MockSeal();
        vm.etch(VRC.SEAL_REGISTRY, address(s).code);
        seal = MockSeal(VRC.SEAL_REGISTRY);
        seal.setClock(progress, ucTime);
        ValidatorRegistry.Genesis memory g = _genesis(n, nMin, nTarget, nMax);
        g.maxM = contMaxM; // VRBase's defaults unless a scenario narrows the budget
        g.distNum = contDistNum;
        g.distDen = contDistDen;
        _deployStanding(g, CUSTODY_ADDR, ELECTION_ADDR);
    }

    // ---- the standing-consent variant ----

    MockCustody internal custody;
    /// @dev The custody and election of the scenario's standing deployment: CUSTODY_ADDR and ELECTION_ADDR for the mock-module
    /// generations (a PoS standing generation's shape, script/VRPosGenesis.s.sol), zero for the PoA ones (script/VRGenesis.s.sol).
    address internal standingCustody;
    address internal standingElection;

    /// @dev The canonical peer ID of a compressed secp256k1 key: a node ID whose transport key is the key itself, so the standing
    /// proofs need no separate transport signature.
    function _peer(bytes memory key) internal pure returns (string memory) {
        return NodeIdText.encode(abi.encodePacked(hex"002508021221", key));
    }

    function _standingDomain() internal view returns (StandingConsent.Deployment memory) {
        return StandingConsent.Deployment(
            ROOT_NETWORK,
            ROOT_GENESIS,
            NETWORK,
            block.chainid,
            VR_ADDR,
            standingCustody,
            standingElection
        );
    }

    /// @dev An offer's custody generation: the binding generation with a custody, zero without one.
    function _custodyGen(uint64 generation) internal view returns (uint64) {
        return standingCustody == address(0) ? 0 : generation;
    }

    /// @dev The standing genesis (script/VRGenesis.s.sol `_standingGenesis`): the standing facet, the deployment, and for each
    /// identity a key-derived owner, peer IDs of its own keys and the ENROLL offer signed by the owner, root and EVM keys.
    function _deployStanding(ValidatorRegistry.Genesis memory g, address custody_, address election)
        internal
    {
        standingCustody = custody_;
        standingElection = election;
        g.standingFacet = STANDING_FACET_ADDR;
        g.rootNetwork = ROOT_NETWORK;
        g.rootGenesis = ROOT_GENESIS;
        g.custody = custody_;
        g.election = election;
        StandingConsent.Deployment memory d = _standingDomain();
        for (uint256 i = 0; i < g.identities.length; ++i) {
            ValidatorRegistry.GenesisIdentity memory gi = g.identities[i];
            uint64 id = uint64(i + 1);
            uint256 opk = OWNER_SEED + id;
            gi.owner = vm.addr(opk);
            Keys memory k = keysOf[id];
            gi.binding.rootNodeID = _peer(k.rootKey);
            gi.binding.evmNodeID = _peer(k.evmKey);
            bytes32 m = StandingConsent.digest(
                d,
                StandingConsent.Offer(gi.owner, id, _custodyGen(1), 1, 0, StandingConsent.ENROLL),
                gi.binding
            );
            gi.standingOwnerProof = _sig(opk, m);
            gi.standingProofs.root = _sig(k.rootPk, m);
            gi.standingProofs.evm = _sig(k.evmPk, m);
        }
        _deploy(g);
        assertTrue(IStanding(VR_ADDR).standingEnabled());
    }

    /// @dev The owner of `id` offers a binding of keys `k` at `custodyGeneration` (VRStandingFacet.offerStandingBinding): the first
    /// offer of an allocated id registers it, a later one stages a replacement (RESUME when the custody generation moves on).
    function _offerStanding(uint64 id, Keys memory k, address payee, uint64 custodyGeneration)
        internal
        returns (bytes32 ref)
    {
        VRStandingFacet sf = VRStandingFacet(VR_ADDR);
        VRLayout.ConsentState memory st = sf.standingState(id);
        address owner = vr.ownerOf(id);
        Registration memory r =
            Registration(_peer(k.rootKey), k.rootKey, _peer(k.evmKey), k.evmKey, payee, st.nonce);
        uint8 action = StandingConsent.ENROLL;
        if (st.version != 0) {
            uint64 prev = sf.standingOffer(id, st.version).custodyGeneration;
            action = st.firstEligible > st.version || custodyGeneration != prev
                ? StandingConsent.RESUME
                : StandingConsent.REPLACE;
        }
        bytes32 m = StandingConsent.digest(
            _standingDomain(),
            StandingConsent.Offer(owner, id, custodyGeneration, st.version + 1, st.nonce, action),
            r
        );
        StandingConsent.Proofs memory p;
        p.root = _sig(k.rootPk, m);
        p.evm = _sig(k.evmPk, m);
        vm.prank(owner);
        sf.offerStandingBinding(id, custodyGeneration, r, p);
        ref = sf.standingOffer(id, st.version + 1).bindingRef;
    }

    /// @dev A fresh identity through the standing facet: an allocated id and its ENROLL offer (custody generation 1 with a custody).
    function _registerStanding() internal returns (uint64 id) {
        Keys memory k = _freshKeys();
        address who = address(uint160(0xD000 + ++regCount));
        vm.prank(who);
        id = VRStandingFacet(VR_ADDR).allocateStandingId(0);
        keysOf[id] = k;
        _offerStanding(id, k, address(uint160(0xE000 + regCount)), _custodyGen(1));
    }

    /// @dev PoaBase's `_admitNew`, its registration through the standing facet in the standing variant.
    function _admitJoiner() internal returns (uint64 id) {
        if (!isStanding) return _admitNew();
        id = _registerStanding();
        _submit(id);
        uint64 c = _action(A_ADMIT, id);
        assertEq(_changeState(c), VRC.CH_ACTIVE, "admit executed");
        assertEq(_st(id), ADMITTED);
    }

    /// @dev PoaBase's `_stageBinding`; in the standing variant a staged standing offer (an output names a staged binding at
    /// generation + 1, and with a custody that is the offer's custody generation).
    function _stage(uint64 id) internal returns (bytes32 ref) {
        if (!isStanding) return _stageBinding(id);
        Keys memory k = _freshKeys();
        IdentityView memory v = vr.identity(id);
        ref = _offerStanding(id, k, v.current.payee, _custodyGen(v.generation + 1));
        assertEq(vr.identity(id).stagedRef, ref);
    }

    /// @dev The liability holder of a holder-module generation: the standing custody in the standing variant (as in a real PoS
    /// generation, whose holder 0 is the custody the standing deployment names), else the MockHolder at HOLDER_ADDR.
    function _oldHolder() internal returns (address h) {
        if (isStanding) return CUSTODY_ADDR;
        deployCodeTo("VRMocks.sol:MockHolder", HOLDER_ADDR);
        return HOLDER_ADDR;
    }

    function _mockAt(address where, bytes32 tag) internal returns (MockModule m) {
        deployCodeTo("VRMocks.sol:MockModule", abi.encode(tag), where);
        m = MockModule(where);
        m.setVR(VR_ADDR);
    }

    /// @dev Opens the block: its clock (one progress unit and one second after the setup) and the ureth block number. Records pushed
    /// after this are the block's import.
    function _openBlock() internal {
        assertLe(seal.recordCount(), 32, "ureth imports the registry's whole log in one block");
        assertEq(vr.recordCursor(), seal.recordCount(), "VR is caught up when the block opens");
        _advance(1, 1);
        vm.roll(BLOCK_NUMBER);
    }

    function _touch() internal view returns (uint256 t) {
        if (isStanding) t += STANDING_FACET_ADDR.code.length + CUSTODY_ADDR.code.length;
        address[11] memory all = [
            VR_ADDR,
            GOV_FACET_ADDR,
            REPAIR_FACET_ADDR,
            RECORDS_FACET_ADDR,
            POA_ADDR,
            COMPOSER_ADDR,
            POA_NEXT_ADDR,
            MOCK_ADDR,
            MOCK_NEXT_ADDR,
            HOLDER_ADDR,
            HOLDER_NEXT_ADDR
        ];
        for (uint256 i = 0; i < all.length; ++i) {
            t += all[i].balance + all[i].code.length;
        }
        t += GOVERNOR_NEXT_ADDR.code.length + DRIVER_ADDR.code.length;
    }

    /// @dev A public transaction after the block's hooks: `gasLimit` is the ureth transaction's limit, forge forwards it less the
    /// intrinsic cost (21,000 plus calldata), so both execute it with the same gas.
    function _queueTx(address to, bytes memory data, uint64 gasLimit) internal {
        _txs.push(PublicTx(to, data, gasLimit, false));
    }

    function _intrinsic(bytes memory data) internal pure returns (uint256 g) {
        g = 21_000;
        for (uint256 i = 0; i < data.length; ++i) {
            g += data[i] == 0 ? 4 : 16;
        }
    }

    /// @dev The block's hooks as ureth runs them (hook.rs `run_hooks`): the cursor gate, exactly one `applyRootRecords(min(H,
    /// available))` when records are available, then `elect(origin)`. Dumps the state before and after and writes the scenario's meta.
    /// @dev The gas the last `_runBlock`'s elect hook used.
    uint256 internal _electGas;

    /// @dev Whether `_runBlock` measures the elect hook cold: every account and storage slot the hook can touch is cooled right before
    /// the call (the setup and `_touch` warmed them), as in the fresh block transaction ureth runs the hook in. It changes no state.
    bool internal _coldElect;

    function _coolHookAccounts() internal {
        address[16] memory all = [
            VR_ADDR,
            GOV_FACET_ADDR,
            REPAIR_FACET_ADDR,
            RECORDS_FACET_ADDR,
            STANDING_FACET_ADDR,
            CUSTODY_ADDR,
            ELECTION_ADDR,
            VRC.SEAL_REGISTRY,
            POA_ADDR,
            COMPOSER_ADDR,
            POA_NEXT_ADDR,
            MOCK_ADDR,
            MOCK_NEXT_ADDR,
            HOLDER_ADDR,
            HOLDER_NEXT_ADDR,
            GOVERNOR_NEXT_ADDR
        ];
        for (uint256 i = 0; i < all.length; ++i) {
            vm.cool(all[i]);
        }
    }

    function _runBlock(uint32 h) internal returns (uint8 outcome) {
        string memory dir = _dir();
        _h = h;
        assertGt(_touch(), 0);
        if (bytes(dir).length != 0) {
            vm.dumpState(string.concat(dir, "/", _name, ".pre.json"));
        }
        uint64 count = seal.recordCount();
        uint64 cursor = vr.recordCursor();
        uint64 n = count - cursor;
        if (n > h) n = h;
        if (n != 0) {
            vm.prank(VRC.SYSTEM_CALLER);
            vr.applyRootRecords(uint32(n));
            assertEq(
                vr.recordCursor(), cursor + n, "the cursor advances by exactly the applied amount"
            );
        }
        if (_coldElect) _coolHookAccounts();
        vm.prank(VRC.SYSTEM_CALLER);
        uint256 g0 = gasleft();
        outcome = vr.elect(ORIGIN);
        _electGas = g0 - gasleft();
        assertLe(outcome, 3);
        assertGt(_touch(), 0);
        if (_txs.length != 0) {
            if (bytes(dir).length != 0) {
                vm.dumpState(string.concat(dir, "/", _name, ".hooks.json"));
            }
            for (uint256 i = 0; i < _txs.length; ++i) {
                PublicTx storage t = _txs[i];
                (bool ok,) = t.to.call{gas: t.gasLimit - _intrinsic(t.data)}(t.data);
                t.success = ok;
            }
        }
        if (bytes(dir).length != 0) {
            vm.dumpState(string.concat(dir, "/", _name, ".post.json"));
            _meta(dir, outcome, n);
        }
    }

    function _meta(string memory dir, uint8 outcome, uint64 applied) internal {
        string memory m = "meta";
        vm.serializeAddress(m, "views", VRGovernanceFacet(GOV_FACET_ADDR).VIEWS());
        vm.serializeString(m, "scenario", _name);
        vm.serializeUint(m, "chainId", block.chainid);
        vm.serializeBytes32(m, "origin", ORIGIN);
        vm.serializeUint(m, "blockNumber", block.number);
        vm.serializeUint(m, "h", _h);
        vm.serializeUint(m, "progress", seal.progress());
        vm.serializeUint(m, "ucTime", seal.ucTime());
        vm.serializeUint(m, "applied", applied);
        vm.serializeUint(m, "outcome", outcome);
        vm.serializeUint(m, "health", vr.health());
        vm.serializeUint(m, "cursor", vr.recordCursor());
        vm.serializeBytes32(m, "openOutput", vr.openOutput());
        vm.serializeBytes32(m, "lastAcked", vr.lastAcked());
        vm.serializeAddress(m, "activeModule", vr.activeModule().module);
        vm.serializeUint(m, "recordCount", seal.recordCount());
        vm.serializeString(m, "txs", _txsJson());
        string memory body = vm.serializeString(m, "records", _records());
        vm.writeJson(body, string.concat(dir, "/", _name, ".meta.json"));
    }

    function _txsJson() internal returns (string memory out) {
        string memory arr = string.concat("txs-", _name);
        out = "{}";
        for (uint256 i = 0; i < _txs.length; ++i) {
            string memory k = string.concat("t", vm.toString(i));
            vm.serializeAddress(k, "to", _txs[i].to);
            vm.serializeBytes(k, "data", _txs[i].data);
            vm.serializeUint(k, "gasLimit", _txs[i].gasLimit);
            string memory last = vm.serializeBool(k, "success", _txs[i].success);
            out = vm.serializeString(arr, k, last);
        }
    }

    function _records() internal returns (string memory out) {
        uint64 n = seal.recordCount();
        string memory arr = string.concat("records-", _name);
        out = "{}";
        for (uint64 i = 0; i < n; ++i) {
            VRRecord memory r = seal.recordAt(i);
            string memory k = string.concat("r", vm.toString(i));
            vm.serializeUint(k, "index", r.index);
            vm.serializeBytes32(k, "recordId", r.recordID);
            vm.serializeBytes32(k, "predecessor", r.predecessor);
            vm.serializeUint(k, "kind", r.kind);
            vm.serializeUint(k, "progress", r.progress);
            vm.serializeUint(k, "ucTime", r.ucTime);
            string memory last = vm.serializeBytes(k, "data", r.data);
            out = vm.serializeString(arr, k, last);
        }
    }

    // ---- records (VRBase's helpers, plus the holder and foreign kinds) ----

    function _recHolderRetirement(uint8 holder, uint64 id, uint64 gen) internal {
        seal.push(
            VRC.REC_HOLDER_RETIREMENT,
            abi.encode(uint256(holder), uint256(id), uint256(gen), keccak256(abi.encode(id, gen)))
        );
    }

    function _recClosure(bytes32 assignment) internal {
        seal.push(
            VRC.REC_CLOSURE,
            abi.encode(
                assignment,
                uint256(1),
                keccak256(abi.encode("h-record", assignment)), // the registry keys a Closure by (epoch, hRecordID, hRound)
                keccak256("terminal"),
                keccak256("exposure"),
                keccak256("key-history")
            )
        );
    }

    // ---- shared setups ----

    /// @dev A MockModule generation of five whose output R is reserved and published (ready in the same call), with a fee change
    /// bound to it; the block imports Ack(R) and Boundary(R).
    function _mockWithPublishedOutput() internal returns (bytes32 rid) {
        _mockGenesis(5, 1, 5, 16);
        _queueScheduled(VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE)));
        rid = _rid("R");
        assertEq(_moduleReserve(rid, true), VRC.ELECT_RESERVED);
        assertEq(_state(rid), VRC.OUT_PUBLISHED);
    }

    function _ackBoundary(bytes32 rid) internal {
        _recAck(rid);
        _recBoundary(rid, _nextEpoch(), false, 0);
    }

    // =============================================================================================
    // the committed fixture is the one these sources generate
    // =============================================================================================

    /// @dev The runtimes in `test/vr/fixtures/vr-hook.json` (`vr-hook-pos.json` with VR_BUILD=pos, `vr-hook-pos-standing.json` with
    /// VR_STANDING=1 as well) are the ones this tree builds at the genesis addresses: a change to VR, a facet, PoA or the composer fails
    /// here until the fixture is regenerated (and ureth's copy with it). The standing fixture's VR runtime carries the standing facet's
    /// address and code hash as immutables, and the fixture holds the facet itself (`standingFacet`).
    function test_fixtureMatchesTheBuiltRuntimes() public {
        _begin("fixture-check");
        _poaGenesis(5, 1, 6, 16);
        string memory f = _fixtureAccounts(
            isStanding
                ? "test/vr/fixtures/vr-hook-pos-standing.json"
                : isPos ? "test/vr/fixtures/vr-hook-pos.json" : "test/vr/fixtures/vr-hook.json"
        );
        string[7] memory roles = [
            "vr",
            "governanceFacet",
            "repairFacet",
            "recordsFacet",
            "poa",
            "composer",
            "standingFacet"
        ];
        address[7] memory where = [
            VR_ADDR,
            GOV_FACET_ADDR,
            REPAIR_FACET_ADDR,
            RECORDS_FACET_ADDR,
            POA_ADDR,
            COMPOSER_ADDR,
            STANDING_FACET_ADDR
        ];
        for (uint256 i = 0; i < (isStanding ? 7 : 6); ++i) {
            string memory key = string.concat(".accounts.", roles[i]);
            assertEq(vm.parseJsonAddress(f, string.concat(key, ".address")), where[i], roles[i]);
            assertEq(
                vm.parseJsonBytes32(f, string.concat(key, ".codeHash")), where[i].codehash, roles[i]
            );
            emit log_named_bytes32(roles[i], where[i].codehash);
        }
        if (!isStanding) {
            assertFalse(vm.keyExistsJson(f, ".accounts.standingFacet"), "no standing facet");
        }
    }

    /// @dev The fixture's `accounts` object without the runtimes' `code` (their addresses and code hashes), read line by line: the
    /// fixtures are several megabytes (the standing one over 8), and reading a whole one into memory and handing it to the JSON
    /// cheatcodes costs more memory gas than a test has. The fold tool writes the object first, one field per line.
    function _fixtureAccounts(string memory path) internal returns (string memory json) {
        assertEq(vm.readLine(path), "{");
        json = "{";
        string memory prev = vm.readLine(path);
        assertEq(prev, ' "accounts": {');
        for (;;) {
            string memory line = vm.readLine(path);
            if (vm.indexOf(line, ' "chainId": ') == 0) break;
            if (vm.indexOf(line, '   "code": ') == 0) continue;
            json = string.concat(json, prev);
            prev = line;
        }
        vm.closeFile(path);
        assertEq(prev, " },", "the accounts object closes before chainId");
        json = string.concat(json, " }}");
    }

    // =============================================================================================
    // real PoA module
    // =============================================================================================

    /// @dev PoA, five members and an admitted joiner: the hook's election reserves and publishes the six-member output.
    function test_poaElect() public {
        _begin("poa-elect");
        _poaGenesis(5, 1, 6, 16);
        uint64 j = _admitJoiner();
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_RESERVED);
        assertEq(_st(j), JOINING);
        assertEq(vr.output(vr.openOutput()).members.length, 6);
    }

    /// @dev PoA, 16 members all with a staged binding: the 16-member output (the output-bound elect of PoaGas.t.sol).
    function test_poaElect16() public {
        _begin("poa-elect-16");
        _poaGenesis(16, 1, 16, 16);
        for (uint64 id = 1; id <= 16; ++id) {
            _stage(id);
        }
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_RESERVED);
        assertEq(vr.output(vr.openOutput()).members.length, 16);
    }

    /// @dev PoA's search-bound elect (PoaGas.t.sol): 16 staged members, two joiners, four ForceRemoves and a continuity budget nothing
    /// passes, so all 64 trials run and the answer is NoCandidate (not a fault).
    function test_poaElectSearch() public {
        _begin("poa-elect-search");
        contMaxM = 1;
        contDistNum = 1;
        contDistDen = 100;
        _poaGenesis(16, 1, 16, 16);
        for (uint64 id = 1; id <= 16; ++id) {
            _stage(id);
        }
        _admitJoiner();
        _admitJoiner();
        uint64[4] memory fr = [uint64(3), 6, 9, 12];
        for (uint256 i = 0; i < 4; ++i) {
            _queue(VRC.K_FORCE_REMOVE, abi.encode(fr[i]));
        }
        _passDelays();
        uint64[] memory p = vr.pendingChanges();
        for (uint256 i = 0; i < p.length; ++i) {
            vr.execute(p[i]);
        }
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.HEALTHY);
    }

    /// @dev The pointer switch through the hook: PoA -> a fresh PoA instance, with a Removing member leaving and a fee change bound
    /// to the switching output. The block's Ack and Boundary install the output, activate the fee change, deliver both records to the
    /// old module, detach it and attach the new one; the new module's election in the same block is not due.
    function test_poaSwitch() public {
        _begin("poa-switch");
        _poaGenesis(5, 1, 6, 16);
        deployCodeTo(
            "PoaElection.sol:PoaElection",
            abi.encode(VR_ADDR, COMPOSER_ADDR, new uint64[](0)),
            POA_NEXT_ADDR
        );
        assertEq(POA_NEXT_ADDR.codehash, POA_ADDR.codehash, "one runtime, two instances");
        uint64 sw = _queueScheduled(
            VRC.K_SET_MODULE, abi.encode(POA_NEXT_ADDR, POA_NEXT_ADDR.codehash, bytes(""))
        );
        uint64 fee = _queueScheduled(
            VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE))
        );
        _action(A_REMOVE, 2);
        (uint8 out, bytes32 rid) = _electPoa();
        assertEq(out, VRC.ELECT_RESERVED);
        assertEq(_changeState(sw), VRC.CH_BOUND);
        assertEq(_changeState(fee), VRC.CH_BOUND);
        _openBlock();
        _ackBoundary(rid);
        _runBlock(H);
        assertEq(vr.activeModule().module, POA_NEXT_ADDR);
        assertEq(_changeState(sw), VRC.CH_ACTIVE);
        assertEq(_changeState(fee), VRC.CH_ACTIVE);
        assertEq(_st(2), EXITED, "the old module saw its Boundary before the detach");
        assertTrue(_eqIds(PoaElection(POA_NEXT_ADDR).members(), _minus(_seq(1, 5), 2)));
        assertEq(vr.health(), VRC.HEALTHY);
    }

    /// @dev Kind 7 with the real PoA: the expiry rejection of a six-member output whose ready bitmap lacks the joiner, then its
    /// closure. The output is Rejected then Closed, its bound work released, and the joiner parked.
    function test_poaRejected() public {
        _begin("poa-rejected");
        _poaGenesis(5, 1, 6, 16);
        uint64 j = _admitJoiner();
        (uint8 out, bytes32 rid) = _electPoa();
        assertEq(out, VRC.ELECT_RESERVED);
        _openBlock();
        // a standing generation's rejection carries no ready bitmap (a nonzero one is malformed there)
        seal.push(
            VRC.REC_OUTPUT_REJECTED,
            abi.encode(rid, uint256(VRC.REJ_EXPIRED), uint256(0), uint256(isStanding ? 0 : 0x1f))
        );
        _recClosed(rid);
        uint8 outcome = _runBlock(H);
        assertEq(_state(rid), VRC.OUT_CLOSED);
        if (isStanding) {
            // standing PoA parks nobody: the closure returns the joiner, and the block's election reserves it again
            assertEq(outcome, VRC.ELECT_RESERVED);
            assertTrue(vr.openOutput() != rid);
            assertEq(_st(j), JOINING);
        } else {
            assertEq(_st(j), PARKED);
        }
    }

    // =============================================================================================
    // record kinds 6 to 8 with a liability holder
    // =============================================================================================

    /// @dev A holder generation (the module is LIABILITY_HOLDER, holder 0 from genesis): one batch with Ack, Boundary, two
    /// HolderRetirements and a foreign Closure. Every record applies, the retirements are marked and the cursor advances by five.
    function test_holderBatch() public {
        _begin("holder-batch");
        address h = _oldHolder();
        module.setCaps(VRC.CAP_LIABILITY_HOLDER);
        module.setHolder(h);
        bytes32 rid = _mockWithPublishedOutput();
        assertEq(vr.holderCount(), 1);
        _openBlock();
        _ackBoundary(rid);
        _recHolderRetirement(0, 2, 1);
        _recClosure(keccak256("a foreign assignment"));
        _recHolderRetirement(0, 3, 1);
        _runBlock(H);
        assertEq(_state(rid), VRC.OUT_ACKNOWLEDGED);
        assertTrue(vr.retired(0, 2, 1));
        assertTrue(vr.retired(0, 3, 1));
        assertEq(vr.health(), VRC.HEALTHY);
    }

    /// @dev The worst Boundary (VRGas.t.sol): 16 members installed, 15 changes activated, the pointer switched with adoption, detach
    /// and attach, a holder entry allocated, and every callback burning to its cap.
    function test_boundaryWorst() public {
        _begin("boundary-worst");
        _mockGenesis(16, 1, 16, 16);
        MockModule next = _mockAt(MOCK_NEXT_ADDR, keccak256("unicity.vr.gas-next"));
        deployCodeTo("VRMocks.sol:MockHolder", HOLDER_NEXT_ADDR);
        next.setCaps(VRC.CAP_ADOPTION_CHECK | VRC.CAP_LIABILITY_HOLDER);
        next.setHolder(HOLDER_NEXT_ADDR);
        _bindSixteen(address(next));
        bytes32 r = _rid("R");
        assertEq(_moduleReserve(r, true), VRC.ELECT_RESERVED);
        assertEq(vr.output(r).changes.length, 16);
        module.setGriefLeave(20_000);
        module.setMode(S_RECORDS, M_GRIEF);
        module.setMode(S_RESOLVED, M_GRIEF);
        module.setMode(6, M_GRIEF); // detach
        next.setMode(S_ATTACH, M_GRIEF);
        next.setMode(8, M_GRIEF); // adoptionReady
        next.setGriefLeave(60_000);
        _openBlock();
        _ackBoundary(r);
        _runBlock(H);
        assertEq(vr.activeModule().module, MOCK_NEXT_ADDR, "switched");
        assertEq(vr.committee().length, 16);
        assertEq(vr.holderCount(), 1);
        assertEq(vr.health(), VRC.HEALTHY, "every callback answered at its cap");
    }

    function _bindSixteen(address nextModule) internal {
        uint64[] memory ids = new uint64[](16);
        uint256 k = 0;
        for (uint256 i = 0; i < 8; ++i) {
            ids[k++] = _queue(
                VRC.K_UPDATE_PARTITION,
                abi.encode(
                    uint32(7 + i),
                    abi.encodePacked(uint8(0x80), uint8(i)),
                    keccak256(abi.encode(i)),
                    new bytes(256)
                )
            );
        }
        ids[k++] =
            _queue(VRC.K_SET_MODULE, abi.encode(nextModule, nextModule.codehash, bytes("init")));
        deployCodeTo("VRMocks.sol:MockHolder", GOVERNOR_NEXT_ADDR);
        ids[k++] =
            _queue(VRC.K_SET_GOVERNOR, abi.encode(GOVERNOR_NEXT_ADDR, GOVERNOR_NEXT_ADDR.codehash));
        ids[k++] = _queue(VRC.K_COMMITTEE_LIMITS, _limitsPayload(1, 16, 16));
        ids[k++] =
            _queue(VRC.K_FEE_PARAMS, abi.encode(uint64(2_000_000), uint64(8), address(0xFEE)));
        uint64 e = vr.config().knownRootEpoch;
        for (uint256 i = 0; i < 4; ++i) {
            ids[k++] = _queue(
                VRC.K_SCHEDULE_ACTIVATION,
                abi.encode(
                    keccak256(abi.encode("unicity.rule/gas", i)),
                    keccak256("rel"),
                    e + 3,
                    uint64(ucTime + 3600),
                    "gas"
                )
            );
        }
        _passDelays();
        for (uint256 i = 0; i < 16; ++i) {
            vr.execute(ids[i]);
        }
    }

    // =============================================================================================
    // native repair
    // =============================================================================================

    /// @dev The worst native elect (VRGas.t.sol): 16 members, four ForceRemove candidates through the full trial search and a limits
    /// change, the module Faulted by a reverting elect in an earlier block.
    function test_nativeWorst() public {
        _begin("native-worst");
        _mockGenesis(16, 1, 16, 16);
        for (uint64 i = 0; i < 4; ++i) {
            _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(3 + 4 * i)));
        }
        _queue(VRC.K_COMMITTEE_LIMITS, _limitsPayload(1, 13, 16));
        _passDelays();
        for (uint64 i = 1; i <= 5; ++i) {
            vr.execute(i);
        }
        module.setMode(S_ELECT, M_REVERT);
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_RESERVED);
        assertEq(vr.output(vr.openOutput()).members.length, 13);
        assertTrue(vr.output(vr.openOutput()).native);
    }

    // =============================================================================================
    // containment at the hook: a misbehaving module never invalidates the block
    // =============================================================================================

    /// @dev The module's elect misbehaves while it would reserve a ready output.
    function _electVariant(string memory name, uint8 mode) internal returns (uint8 outcome) {
        _begin(name);
        _mockGenesis(5, 1, 5, 16);
        module.setElect(VRC.ELECT_RESERVED, true, _rid("R"));
        module.setMode(S_ELECT, mode);
        _openBlock();
        outcome = _runBlock(H);
    }

    function test_electRevert() public {
        assertEq(_electVariant("elect-revert", M_REVERT), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
    }

    function test_electOutOfGas() public {
        assertEq(_electVariant("elect-oog", M_BURN), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
    }

    function test_electMalformed() public {
        assertEq(_electVariant("elect-malformed", M_MALFORMED), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
    }

    function test_electHugeReturn() public {
        assertEq(_electVariant("elect-huge", M_HUGE), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
    }

    function test_electWriteThenRevert() public {
        assertEq(_electVariant("elect-write-revert", M_WRITE_THEN_REVERT), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(module.sideEffect(), 0, "the module's write rolled back with its frame");
        assertEq(vr.openOutput(), bytes32(0));
    }

    /// @dev The module re-enters every VR mutator with a well-formed call, then answers: register, proposeBinding and the other
    /// locked mutators are refused with Locked, the hooks with NotSystemCaller and the step entry points with NotSelf; the lock-exempt
    /// `invalidate` (of an unknown result) succeeds and changes nothing. The reservation stands and nothing faults.
    function test_electReenter() public {
        assertEq(_electVariant("elect-reenter", M_REENTER), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(module.reentryAttempts(), 14);
        assertEq(module.reentryRefusals(), 13);
        bytes4 locked = bytes4(keccak256("Locked()"));
        assertEq(module.reentryErrors(11), locked, "register");
        assertEq(module.reentryErrors(12), locked, "proposeBinding");
        assertEq(module.reentryErrors(13), bytes4(0), "invalidate is lock-exempt");
        assertEq(module.reentryErrors(0), locked, "publish");
    }

    /// @dev The module re-enters `publish` and lets the revert bubble: a fault.
    function test_electReenterBubble() public {
        assertEq(_electVariant("elect-reenter-bubble", M_REENTER_BUBBLE), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
    }

    /// @dev The module burns its elect cap down to 20,000 and then answers: VR's own work still fits.
    function test_electGrief() public {
        assertEq(_electVariant("elect-grief", M_GRIEF), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.HEALTHY);
    }

    /// @dev The module reserves ready, then its outputOf misbehaves (or serves an output VR rejects): the reservation rolls back and the
    /// module is Faulted.
    function _outputVariant(string memory name, uint8 mode, bool wrongPredecessor) internal {
        _begin(name);
        _mockGenesis(5, 1, 5, 16);
        module.setElect(VRC.ELECT_RESERVED, true, _rid("R"));
        module.setMode(S_OUTPUT, mode);
        if (wrongPredecessor) module.setOverrides(0, keccak256("not the predecessor"));
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(vr.openOutput(), bytes32(0));
        assertEq(_state(_rid("R")), VRC.OUT_NONE);
    }

    function test_outputMalformed() public {
        _outputVariant("output-malformed", M_MALFORMED, false);
    }

    /// @dev A successful 16-member Ready answer one byte above the 5,408-byte cap (VR refuses it before copying): a fault.
    function test_outputOversize() public {
        _begin("output-oversize");
        _mockGenesis(16, 1, 16, 16);
        module.setElect(VRC.ELECT_RESERVED, true, _rid("R"));
        module.setMode(S_OUTPUT, M_OVERSIZE);
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(vr.openOutput(), bytes32(0));
        assertEq(_state(_rid("R")), VRC.OUT_NONE);
        // the same module without the extra byte returns exactly the cap and is accepted
        (bool ok, bytes memory ret) =
            address(module).staticcall(abi.encodeCall(MockModule.outputOf, (_rid("R"))));
        assertTrue(ok);
        assertEq(ret.length, 5409);
    }

    /// @dev The module builds a 1 MiB return and runs out of gas expanding memory in its own frame (MemoryOOG): a failed call, not
    /// oversized return data; output-oversize covers the size check itself.
    function test_outputHuge() public {
        _outputVariant("output-huge", M_HUGE, false);
    }

    function test_outputInvalid() public {
        _outputVariant("output-invalid", 0, true);
    }

    /// @dev The block's Ack and Boundary of the module's published output, with one callback misbehaving: the records still apply,
    /// the cursor advances by two and the module is Faulted (or, for detach, which never faults, nothing).
    function _recordsVariant(string memory name, uint8 step, uint8 mode) internal {
        _begin(name);
        bytes32 rid = _mockWithPublishedOutput();
        module.setMode(step, mode);
        _openBlock();
        _ackBoundary(rid);
        _runBlock(H);
        assertEq(vr.recordCursor(), 2 + _fillRecords);
        assertEq(_state(rid), VRC.OUT_ACKNOWLEDGED);
        assertEq(vr.health(), VRC.FAULTED);
    }

    function test_recordsRevert() public {
        _recordsVariant("records-revert", S_RECORDS, M_REVERT);
    }

    function test_recordsOutOfGas() public {
        _recordsVariant("records-oog", S_RECORDS, M_BURN);
    }

    function test_recordsHugeReturn() public {
        _recordsVariant("records-huge", S_RECORDS, M_HUGE);
    }

    function test_recordsReturnWord() public {
        _recordsVariant("records-word", S_RECORDS, M_RETURN_WORD);
    }

    function test_recordsReenterBubble() public {
        _recordsVariant("records-reenter", S_RECORDS, M_REENTER_BUBBLE);
    }

    function test_resolvedRevert() public {
        _recordsVariant("resolved-revert", S_RESOLVED, M_REVERT);
    }

    function test_resolvedOutOfGas() public {
        _recordsVariant("resolved-oog", S_RESOLVED, M_BURN);
    }

    /// @dev A switch whose new module's attach reverts: the pointer moves, the attach fails, the module is Faulted and no holder entry
    /// is consumed; the block stays valid.
    function test_attachRevert() public {
        _begin("attach-revert");
        _mockGenesis(5, 1, 5, 16);
        MockModule next = _mockAt(MOCK_NEXT_ADDR, keccak256("unicity.vr.next"));
        next.setMode(S_ATTACH, M_REVERT);
        uint64 sw = _queueScheduled(
            VRC.K_SET_MODULE, abi.encode(MOCK_NEXT_ADDR, MOCK_NEXT_ADDR.codehash, bytes(""))
        );
        bytes32 rid = _rid("R");
        assertEq(_moduleReserve(rid, true), VRC.ELECT_RESERVED);
        assertEq(_changeState(sw), VRC.CH_BOUND);
        _openBlock();
        _ackBoundary(rid);
        _runBlock(H);
        assertEq(vr.activeModule().module, MOCK_NEXT_ADDR);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(vr.holderCount(), 0);
    }

    // =============================================================================================
    // the maximum compound paths: modules at VR's maximum accepted caps (design 3.3.4)
    // =============================================================================================

    function _maxBounds(MockModule m) internal {
        m.setBounds(
            [
                CAP_ELECT,
                CAP_OUTPUT,
                CAP_RECORD,
                CAP_RESOLVED,
                CAP_ATTACH,
                CAP_DETACH,
                CAP_GOV,
                CAP_ADOPT
            ]
        );
    }

    /// @dev A mock generation whose module advertises VR's maximum caps (read at genesis), with its output R reserved and published.
    function _maxModuleWithPublishedOutput(uint256 n) internal returns (bytes32 rid) {
        _maxBounds(module);
        _mockGenesis(n, 1, uint32(n), 16);
        rid = _rid("R");
        assertEq(_moduleReserve(rid, true), VRC.ELECT_RESERVED);
        assertEq(_state(rid), VRC.OUT_PUBLISHED);
    }

    /// @dev Ack(R), Boundary(R) and H - 2 foreign Closures: a full H batch (32 for the PoA build, 16 for the PoS-capable one),
    /// delivered to the module in one onRecords of H. The scenario names keep "batch32" (the fixture's and ureth's key).
    function _batch32(bytes32 rid) internal {
        _ackBoundary(rid);
        for (uint256 i = 0; i < H - 2; ++i) {
            _recClosure(keccak256(abi.encode("a foreign assignment", i)));
        }
        assertEq(seal.recordCount(), H);
    }

    /// @dev A full H batch at the maximum record cap (CAP_RECORD per record, H x CAP_RECORD for the batch) with a healthy delivery that burns its
    /// whole cap before answering, and an onResolved that burns its 500,000 cap: every record applies, both callbacks ran with the
    /// right content, and the module stays Healthy.
    function test_batch32Max() public {
        _begin("batch32-max");
        bytes32 rid = _maxModuleWithPublishedOutput(5);
        module.clearLog();
        module.setGriefLeave(20_000);
        module.setMode(S_RECORDS, M_GRIEF);
        module.setMode(S_RESOLVED, M_GRIEF);
        _openBlock();
        _batch32(rid);
        _runBlock(H);
        assertEq(vr.recordCursor(), H);
        assertEq(_state(rid), VRC.OUT_ACKNOWLEDGED);
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(module.logLength(), 3);
        assertEq(module.log(0), "onResolved:1");
        assertEq(module.log(1), string.concat("onRecords:0:", vm.toString(uint256(H))));
        assertEq(module.log(2), "elect");
    }

    /// @dev PoS-capable build only: the full H batch with the H - 2 ordinary records HolderRetirements (each writes a fresh slot) on
    /// holder 0, the old module being the liability holder; the same burning delivery as `batch32-max`.
    function test_batchRetire() public {
        _configure();
        if (!isPos) return;
        _begin("batch32-retire");
        _maxBounds(module);
        _holderOldModule();
        _mockGenesis(5, 1, 5, 16);
        bytes32 rid = _rid("R");
        assertEq(_moduleReserve(rid, true), VRC.ELECT_RESERVED);
        module.clearLog();
        module.setGriefLeave(20_000);
        module.setMode(S_RECORDS, M_GRIEF);
        module.setMode(S_RESOLVED, M_GRIEF);
        if (isStanding) custody.setGrief(true, 60_000); // the standing custody takes the batch instead
        _openBlock();
        _ackBoundary(rid);
        for (uint256 i = 0; i < H - 2; ++i) {
            _filler(i);
        }
        assertEq(seal.recordCount(), H);
        _runBlock(H);
        assertEq(vr.recordCursor(), H);
        assertEq(_state(rid), VRC.OUT_ACKNOWLEDGED);
        assertEq(vr.health(), VRC.HEALTHY);
        assertTrue(vr.retired(0, 100 + (H - 3), 1));
        if (isStanding) {
            // holder 0 is the standing custody: it takes the batch, holder 0's module gets no onRecords
            assertEq(custody.cursor(), H);
            assertEq(module.log(1), "elect");
        } else {
            assertEq(module.log(1), string.concat("onRecords:0:", vm.toString(uint256(H))));
        }
    }

    /// @dev The same batch with an onRecords that exhausts its H x CAP_RECORD cap: the H records still apply (cursor + 32, R
    /// Acknowledged), the module's onRecords frame rolls back (no log entry) and the module is Faulted.
    function test_batch32Exhausted() public {
        _begin("batch32-exhausted");
        bytes32 rid = _maxModuleWithPublishedOutput(5);
        module.clearLog();
        module.setMode(S_RECORDS, M_BURN);
        _openBlock();
        _batch32(rid);
        _runBlock(H);
        assertEq(vr.recordCursor(), H);
        assertEq(_state(rid), VRC.OUT_ACKNOWLEDGED);
        assertEq(vr.lastAcked(), rid);
        assertEq(vr.health(), VRC.FAULTED);
        assertEq(module.logLength(), 1, "only onResolved ran to completion");
        assertEq(module.log(0), "onResolved:1");
    }

    /// @dev Sixteen bound changes with the largest legal payloads: Σ exactly MAX_BOUND_PAYLOAD (64 KiB), the SetModule at
    /// MAX_CHANGE_PAYLOAD (16 KiB, its initData 16,256 bytes), 8 root-side UpdatePartitions sharing the rest.
    function _bindSixteenMax(address nextModule) internal returns (bytes memory initData) {
        uint64[] memory ids;
        (ids, initData) = _queueSixteenMax(nextModule);
        _passDelays();
        for (uint256 i = 0; i < 16; ++i) {
            vr.execute(ids[i]);
        }
    }

    /// @dev Queues _bindSixteenMax's sixteen changes without scheduling them.
    function _queueSixteenMax(address nextModule)
        internal
        returns (uint64[] memory ids, bytes memory initData)
    {
        ids = new uint64[](16);
        uint256 k = 0;
        uint256 total = 0;
        initData = new bytes(VRC.MAX_CHANGE_PAYLOAD - 128);
        for (uint256 i = 0; i < initData.length; ++i) {
            initData[i] = bytes1(uint8(i * 7 + 1));
        }
        bytes memory p = abi.encode(nextModule, nextModule.codehash, initData);
        assertEq(p.length, VRC.MAX_CHANGE_PAYLOAD);
        ids[k++] = _queue(VRC.K_SET_MODULE, p);
        total += p.length;
        deployCodeTo("VRMocks.sol:MockHolder", GOVERNOR_NEXT_ADDR);
        p = abi.encode(GOVERNOR_NEXT_ADDR, GOVERNOR_NEXT_ADDR.codehash);
        ids[k++] = _queue(VRC.K_SET_GOVERNOR, p);
        total += p.length;
        p = _limitsPayload(1, 16, 16);
        ids[k++] = _queue(VRC.K_COMMITTEE_LIMITS, p);
        total += p.length;
        p = abi.encode(uint64(2_000_000), uint64(8), address(0xFEE));
        ids[k++] = _queue(VRC.K_FEE_PARAMS, p);
        total += p.length;
        uint64 e = vr.config().knownRootEpoch;
        for (uint256 i = 0; i < 4; ++i) {
            p = abi.encode(
                keccak256(abi.encode("unicity.rule/gas", i)),
                keccak256("rel"),
                e + 3,
                uint64(ucTime + 3600),
                "gas"
            );
            ids[k++] = _queue(VRC.K_SCHEDULE_ACTIVATION, p);
            total += p.length;
        }
        // 8 UpdatePartitions (224 bytes plus their last field each) fill the remaining bytes exactly
        uint256 rest = VRC.MAX_BOUND_PAYLOAD - total;
        uint256 each = ((rest / 8 - 224) / 32) * 32;
        for (uint256 i = 0; i < 8; ++i) {
            uint256 len = i == 0 ? rest - 7 * (224 + each) - 224 : each;
            p = abi.encode(
                uint32(7 + i),
                abi.encodePacked(uint8(0x80), uint8(i)),
                keccak256(abi.encode(i)),
                new bytes(len)
            );
            assertLe(p.length, VRC.MAX_CHANGE_PAYLOAD);
            ids[k++] = _queue(VRC.K_UPDATE_PARTITION, p);
            total += p.length;
        }
        assertEq(total, VRC.MAX_BOUND_PAYLOAD, "the bound payloads sum to exactly 64 KiB");
    }

    // =============================================================================================
    // legal occupancy (VT-04b, astra #1217 r1): the PoS-capable build's maximum scenarios run at the frozen ceilings
    // =============================================================================================

    /// @dev Records the occupancy fill left in the log (applied before the block; ureth imports them with the block's).
    uint64 internal _fillRecords;

    /// @dev Fills the activation table to `n` entries through the real path (rounds of 15 ScheduleActivation changes, each round an
    /// output reserved, acknowledged and applied), every entry on a distinct rule (the insertion search scans the whole table) and
    /// every entry due at the epoch the scenario's own Boundary installs, after one more ordinary Boundary (the Boundary latches all 60). PoS build only.
    function _occupyActivations(uint256 n) internal {
        if (!isPos) return;
        uint256 rounds = (n + 14) / 15;
        // every schedule targets one common epoch: the last round queues at known + rounds - 1 and needs epoch >= known + 3 more, an
        // ordinary Boundary (an output without changes) follows the fill, and the scenario's own Boundary installs the common epoch, so
        // all `n` entries are due together and latched at once (astra #1217 r2: the worst reachable history)
        uint64 due = vr.config().knownRootEpoch + uint64(rounds) + 2;
        uint256 done = 0;
        for (uint256 r = 0; r < rounds; ++r) {
            uint256 cnt = n - done < 15 ? n - done : 15;
            uint64[] memory ids = new uint64[](cnt);
            for (uint256 i = 0; i < cnt; ++i) {
                ids[i] = _queue(
                    VRC.K_SCHEDULE_ACTIVATION,
                    abi.encode(
                        keccak256(abi.encode("unicity.rule/occupy", done + i)),
                        keccak256("rel"),
                        due,
                        uint64(ucTime + 3600),
                        "occ"
                    )
                );
            }
            _passDelays();
            for (uint256 i = 0; i < cnt; ++i) {
                vr.execute(ids[i]);
            }
            module.setMembers(vr.committee());
            bytes32 rid = keccak256(abi.encode("occupy round", r));
            assertEq(_moduleReserve(rid, true), VRC.ELECT_RESERVED);
            assertEq(vr.output(rid).changes.length, cnt);
            _recAck(rid);
            _recBoundary(rid, _nextEpoch(), false, 0);
            _applyAll();
            done += cnt;
        }
        {
            // the intervening ordinary Boundary: an output without changes, acknowledged and applied
            module.setMembers(vr.committee());
            bytes32 rid = keccak256("occupy ordinary round");
            assertEq(_moduleReserve(rid, true), VRC.ELECT_RESERVED);
            assertEq(vr.output(rid).changes.length, 0);
            _recAck(rid);
            _recBoundary(rid, _nextEpoch(), false, 0);
            _applyAll();
        }
        _fillRecords = seal.recordCount();
        assertEq(uint256(vr.activationCount()), n);
        assertEq(
            vr.config().knownRootEpoch + 1, due, "the scenario's Boundary installs the due epoch"
        );
    }

    /// @dev Fills the pending queue to 32 with changes that stay unbound: fourteen UpdatePartitions on distinct partitions and two SetParameters, queued and
    /// executed (due) after the scenario's own sixteen, which have already taken the bound set (root-side cap 8, total cap 16).
    function _occupyPending() internal {
        if (!isPos) return;
        uint64[] memory ids = new uint64[](16);
        ids[14] = _queue(VRC.K_SET_PARAMETERS, _timingPayload(800, 400, 10_000, 18_000));
        ids[15] = _queue(VRC.K_SET_PARAMETERS, _timingPayload(800, 300, 10_000, 18_000));
        for (uint256 i = 0; i < 14; ++i) {
            ids[i] = _queue(
                VRC.K_UPDATE_PARTITION,
                abi.encode(
                    uint32(100 + i),
                    abi.encodePacked(uint8(0x80), uint8(100 + i)),
                    keccak256(abi.encode("extra", i)),
                    new bytes(32)
                )
            );
        }
        _passDelays();
        // Only one SetParameters can be Scheduled, so the last stays Queued.
        for (uint256 i = 0; i < 15; ++i) {
            vr.execute(ids[i]);
        }
        assertEq(vr.pendingChanges().length, 32, "the pending queue is full");
    }

    /// @dev The next module of the switch at VR's maximum caps, with adoption and a liability holder.
    function _maxNext() internal returns (MockModule next) {
        next = _mockAt(MOCK_NEXT_ADDR, keccak256("unicity.vr.max-next"));
        deployCodeTo("VRMocks.sol:MockHolder", HOLDER_NEXT_ADDR);
        next.setCaps(VRC.CAP_ADOPTION_CHECK | VRC.CAP_LIABILITY_HOLDER);
        next.setHolder(HOLDER_NEXT_ADDR);
        _maxBounds(next);
    }

    /// @dev The compound module-path election at VR's maximum caps: 16 members, 16 bound changes with the largest legal payloads (8
    /// root-side), the module's elect burning its 4,000,000 cap and its outputOf its 1,000,000 cap before serving the 16-member Ready
    /// output, which VR validates, binds and publishes. Healthy.
    function test_electMax() public {
        _begin("elect-max");
        _maxBounds(module);
        _mockGenesis(16, 1, 16, 16);
        MockModule next = _maxNext();
        _occupyActivations(60);
        _bindSixteenMax(address(next));
        _occupyPending();
        module.setMembers(vr.committee());
        module.setMode(S_ELECT, M_GRIEF);
        module.setMode(S_OUTPUT, M_GRIEF);
        module.setGriefLeave(700_000);
        module.setElect(VRC.ELECT_RESERVED, true, _rid("R"));
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(vr.openOutput(), _rid("R"));
        assertEq(vr.output(_rid("R")).members.length, 16);
        assertEq(vr.output(_rid("R")).changes.length, 16);
        assertEq(_state(_rid("R")), VRC.OUT_PUBLISHED);
    }

    /// @dev The 16-member pointer-switch Boundary at VR's maximum caps, delivered on its own: the Ack applied in an earlier block,
    /// this block imports the Boundary alone. It installs 16 members, activates 15 changes with the largest legal payloads, and
    /// switches with every callback burning its maximum cap: onResolved (500,000), adoption (1,000,000), the old module's onRecords
    /// (1,500,000), detach (500,000) and attach (3,000,000, with the 16,256-byte initData in its context). Healthy, holder allocated.
    function test_switchMax() public {
        _begin("switch-max");
        _maxBounds(module);
        _mockGenesis(16, 1, 16, 16);
        MockModule next = _maxNext();
        _occupyActivations(60);
        bytes memory initData = _bindSixteenMax(address(next));
        _occupyPending();
        bytes32 r = _rid("R");
        assertEq(_moduleReserve(r, true), VRC.ELECT_RESERVED);
        assertEq(vr.output(r).changes.length, 16);
        _recAck(r);
        _apply(1);
        assertEq(vr.pendingPair(), r, "the Ack staged the pair a block earlier");
        module.clearLog();
        module.setGriefLeave(20_000);
        module.setMode(S_RECORDS, M_GRIEF);
        module.setMode(S_RESOLVED, M_GRIEF);
        module.setMode(S_DETACH, M_GRIEF);
        next.setMode(S_ATTACH, M_GRIEF);
        next.setMode(S_ADOPT, M_GRIEF);
        next.setGriefLeave(60_000);
        _openBlock();
        _recBoundary(r, _nextEpoch(), false, 0);
        _runBlock(H);
        assertEq(vr.recordCursor(), 2 + _fillRecords);
        assertEq(vr.activeModule().module, MOCK_NEXT_ADDR, "switched");
        assertEq(vr.health(), VRC.HEALTHY, "every callback answered at its maximum cap");
        assertEq(vr.committee().length, 16);
        assertEq(vr.holderCount(), 1);
        assertEq(module.log(0), "onResolved:1");
        assertEq(
            module.log(1),
            string.concat("onRecords:", vm.toString(_fillRecords + 1), ":1"),
            "the old module got the Boundary before the detach"
        );
        assertEq(module.log(2), "detach");
        assertEq(next.log(0), "attach");
        assertEq(next.attachMembers(), 16);
        assertEq(next.attachInitHash(), keccak256(initData), "attach saw the whole initData");
        assertEq(next.attachPrevious(), MOCK_ADDR);
    }

    /// @dev The combined fixtures of the VR batch rule (astra, urethhook r2; VT-14 acceptance: bft-core b1state CheckVRHookGas). One
    /// H-record call carries the 16-member, 64 KiB switching output's Ack, H - 2 ordinary records and its Boundary, the switch at
    /// the start, the middle or the end of the batch, with both modules' record callbacks and every switch callback burning their
    /// maximum caps. The batch rule's reservation, R_32 + B, must cover each of them: the single-live-output invariant allows one
    /// switch per call, and its two onRecords segments sum to at most H records.
    function test_mixedFirst() public {
        _begin("mixed-first");
        _mixed(0);
    }

    function test_mixedMiddle() public {
        _begin("mixed-middle");
        _mixed((H - 2) / 2);
    }

    function test_mixedLast() public {
        _begin("mixed-last");
        _mixed(H - 2);
    }

    /// @dev The ordinary record that fills a batch: a foreign Closure (no state change), or, in the PoS-capable build's fixtures, a
    /// HolderRetirement on holder 0 (a fresh retirement slot written per record: the more expensive legal ordinary record).
    function _filler(uint256 i) internal {
        if (isPos) _recHolderRetirement(0, 100 + uint64(i), 1);
        else _recClosure(keccak256(abi.encode("mixed ordinary", i)));
    }

    /// @dev The old module is the liability holder in the PoS-capable fixtures (holder 0), so retirements are legal records.
    /// In the standing variant that holder is the standing custody, which then takes the old module's records (VR delivers no
    /// onRecords to holder 0's module) and is handed each batch at CAP_RECORD per record.
    function _holderOldModule() internal {
        if (!isPos) return;
        address h = _oldHolder();
        module.setCaps(VRC.CAP_LIABILITY_HOLDER);
        module.setHolder(h);
    }

    function _mixed(uint256 beforeBoundary) internal {
        _maxBounds(module);
        _holderOldModule();
        _mockGenesis(16, 1, 16, 16);
        MockModule next = _maxNext();
        _occupyActivations(60);
        _bindSixteenMax(address(next));
        _occupyPending();
        bytes32 r = _rid("R");
        assertEq(_moduleReserve(r, true), VRC.ELECT_RESERVED);
        module.clearLog();
        module.setGriefLeave(20_000);
        module.setMode(S_RECORDS, M_GRIEF);
        module.setMode(S_RESOLVED, M_GRIEF);
        module.setMode(S_DETACH, M_GRIEF);
        next.setMode(S_ATTACH, M_GRIEF);
        next.setMode(S_ADOPT, M_GRIEF);
        next.setMode(S_RECORDS, M_GRIEF);
        next.setGriefLeave(60_000);
        if (isStanding) custody.setGrief(true, 60_000); // the custody burns its H x CAP_RECORD as well
        _openBlock();
        if (isPos) {
            // the root appends a Boundary right after its Ack: the leading records go before the pair (astra #1217 r2)
            for (uint256 i; i < beforeBoundary; ++i) {
                _filler(i);
            }
            _recAck(r);
        } else {
            _recAck(r);
            for (uint256 i; i < beforeBoundary; ++i) {
                _filler(i);
            }
        }
        _recBoundary(r, _nextEpoch(), false, 0);
        for (uint256 i = beforeBoundary; i < H - 2; ++i) {
            _filler(i);
        }
        _runBlock(H);
        assertEq(vr.recordCursor(), H + _fillRecords);
        assertEq(_state(r), VRC.OUT_ACKNOWLEDGED);
        assertEq(vr.activeModule().module, MOCK_NEXT_ADDR, "switched");
        assertEq(vr.health(), VRC.HEALTHY, "every callback answered at its maximum cap");
        assertEq(vr.committee().length, 16);
        assertEq(vr.holderCount(), isPos ? 2 : 1);
        string memory through = string.concat(
            "onRecords:", vm.toString(_fillRecords), ":", vm.toString(beforeBoundary + 2)
        );
        assertEq(module.log(0), "onResolved:1");
        if (isStanding) {
            // the standing custody (holder 0) took the whole batch up front; the old module, holder 0's, gets no onRecords
            assertEq(custody.cursor(), H + _fillRecords);
            assertEq(module.log(1), "detach");
        } else {
            assertEq(module.log(1), through, "the old module's segment runs through the Boundary");
            assertEq(module.log(2), "detach");
        }
        assertEq(next.log(0), "attach");
        if (beforeBoundary < H - 2) {
            assertEq(
                next.log(1),
                string.concat(
                    "onRecords:",
                    vm.toString(_fillRecords + beforeBoundary + 2),
                    ":",
                    vm.toString(H - 2 - beforeBoundary)
                ),
                "the new module gets the rest"
            );
        }
    }

    // =============================================================================================
    // standing consent (VR_STANDING=1 only): the paths a standing generation adds, at their worst
    // =============================================================================================

    /// @dev The committee with every member's staged binding at generation + 1 (the words of `vr.identity(id).staged`).
    function _stagedMembers() internal view returns (Member[] memory ms) {
        ms = vr.committee();
        for (uint256 i = 0; i < ms.length; ++i) {
            IdentityView memory v = vr.identity(ms[i].id);
            assertTrue(v.stagedRef != 0, "staged");
            ms[i].generation = v.generation + 1;
            ms[i].rootNodeWord = v.staged.rootNodeWord;
            ms[i].rootKeyHash = v.staged.rootKeyHash;
            ms[i].evmNodeWord = v.staged.evmNodeWord;
            ms[i].evmKeyHash = v.staged.evmKeyHash;
            ms[i].payee = v.staged.payee;
        }
    }

    /// @dev A mock generation of 16 whose module is the liability holder with the standing custody as holder 0, as in a real PoS
    /// standing generation (the adapter's holder is the custody the deployment names): VR hands the custody every record batch
    /// (CAP_RECORD per record) and the native repair's lot reservation, and delivers the module no onRecords.
    function _custodyGeneration16() internal {
        module.setCaps(VRC.CAP_LIABILITY_HOLDER);
        module.setHolder(_oldHolder());
        _mockGenesis(16, 1, 16, 16);
        assertEq(vr.holderAt(0).holder, CUSTODY_ADDR, "custody is holder 0");
    }

    /// @dev The standing output path at its maximum, with a Boundary in the same block. Every member of the 16-member committee has
    /// staged a standing replacement at the next custody generation (same keys and node IDs, a new payee: a bond-cycle re-offer, so
    /// continuity sees no binding change), and output R1 captured all 16 staged offers. The block imports a full H batch: H - 2
    /// HolderRetirements on holder 0, then Ack(R1) and Boundary(R1). The custody burns its whole H x CAP_RECORD batch cap; the
    /// Boundary installs R1, reading each seat's `outputConsent` and clearing all 16 staged offers and staged bindings, and latches 60
    /// activations. Then the module's election (elect and outputOf burning to their caps, as in elect-max) reports R2 ready: 16
    /// members, each one's standing offer captured into `outputConsent` and folded into the `standingRoster`, with 16 bound changes of
    /// the largest legal payloads and the pending queue full. The module's onResolved burns its own cap down to 20,000 together with the
    /// 16 clears and captures (its own floor: elect and outputOf keep 700,000, which outputOf needs to answer).
    function test_standingReadyBoundary() public {
        _configure();
        if (!isStanding) return;
        _begin("standing-ready-boundary");
        _maxBounds(module);
        _custodyGeneration16();
        MockModule next = _maxNext();
        _occupyActivations(60);
        for (uint64 id = 1; id <= 16; ++id) {
            Keys memory k = keysOf[id];
            IdentityView memory v = vr.identity(id);
            _offerStanding(id, k, address(uint160(0xF000 + id)), v.generation + 1);
        }
        module.setMembers(_stagedMembers());
        bytes32 r1 = _rid("R1");
        assertEq(_moduleReserve(r1, true), VRC.ELECT_RESERVED);
        assertEq(_state(r1), VRC.OUT_PUBLISHED);
        assertEq(vr.output(r1).changes.length, 0);
        _bindSixteenMax(address(next));
        _occupyPending();
        module.clearMembers(); // R2 is the committee in force when it is elected: the one R1's Boundary installs
        module.clearLog();
        module.setMode(S_ELECT, M_GRIEF);
        module.setMode(S_OUTPUT, M_GRIEF);
        module.setMode(S_RESOLVED, M_GRIEF);
        module.setGriefLeave(700_000);
        MockModuleFloors(MOCK_ADDR).setGriefLeaveOf(MockModule.onResolved.selector, 20_000);
        module.setElect(VRC.ELECT_RESERVED, true, _rid("R2"));
        custody.setGrief(true, 60_000);
        _openBlock();
        for (uint256 i = 0; i < H - 2; ++i) {
            _filler(i);
        }
        _recAck(r1);
        _recBoundary(r1, _nextEpoch(), false, 0);
        assertEq(seal.recordCount() - _fillRecords, H);
        assertEq(_runBlock(H), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(_state(r1), VRC.OUT_ACKNOWLEDGED);
        assertEq(custody.cursor(), seal.recordCount(), "the custody followed the whole batch");
        bytes32 r2 = _rid("R2");
        assertEq(vr.openOutput(), r2);
        assertEq(_state(r2), VRC.OUT_PUBLISHED);
        assertEq(vr.output(r2).members.length, 16);
        assertEq(vr.output(r2).changes.length, 16);
        for (uint64 id = 1; id <= 16; ++id) {
            VRLayout.ConsentState memory st = VRStandingFacet(VR_ADDR).standingState(id);
            assertEq(st.current, 2, "R1 installed the staged offer");
            assertEq(st.staged, 0, "and cleared it");
            assertEq(vr.identity(id).generation, 2);
            assertEq(vr.identity(id).stagedRef, bytes32(0));
        }
        assertTrue(_roster(r2) != 0, "R2's roster");
        assertEq(module.log(0), "onResolved:1");
        assertEq(module.log(1), "elect");
        assertEq(module.logLength(), 2, "holder 0's module gets no onRecords");
    }

    function _roster(bytes32 rid) internal view returns (bytes32) {
        return vm.load(VR_ADDR, keccak256(abi.encode(rid, uint256(VRC.NAMESPACE) + 61)));
    }

    /// @dev What the custody's reserveNative leaves of its forwarded gas in the standing-native scenarios: enough to return the lots and
    /// record the reservation, so it uses its whole CAP_ELECT. The step budget's NATIVE_VR_GAS covers VR's own native work around the call
    /// (the trial search before it and the 16-seat publication with the standing captures after it), so the repair still publishes.
    uint256 internal constant NATIVE_CUSTODY_LEAVE = 60_000;

    /// @dev VRShared.NATIVE_VR_GAS (internal there): the custody repair step's allowance for VR's own work around the custody's call.
    uint256 internal constant NATIVE_VR_GAS = 7_500_000;

    /// @dev VR's own work in the custody repair step (the elect hook less what the custody's reserveNative spent) keeps a 30% margin
    /// under NATIVE_VR_GAS: a change that makes the native search or publication dearer fails here, not as a repair that cannot publish.
    function _nativeWorkFits(uint256 hookGas) internal view {
        uint256 own = hookGas - (custody.nativeForwarded() - custody.nativeLeft());
        console2.log("VR's own work in the custody repair step:", own);
        assertLe(
            own * 13 / 10, NATIVE_VR_GAS, "VR's native work keeps a 30% margin under NATIVE_VR_GAS"
        );
    }

    /// @dev The custody was called with its whole CAP_ELECT (it reads gasleft() after its own dispatch, under 1,000 gas) and used it.
    function _custodyUsedItsCap() internal view {
        assertGe(
            custody.nativeForwarded() + 1_000,
            CAP_ELECT,
            "the custody is called with its whole CAP_ELECT"
        );
    }

    /// @dev The custody repair scenarios' queue at its legal maximum: MAX_PENDING_CHANGES (32) changes, every one of them
    /// scanned by the candidate search and the binding. Four ForceRemoves of members 3, 7, 11 and 15 (MAX_PENDING_FORCE) come first;
    /// then the sixteen largest-payload changes of _bindSixteenMax (MAX_BOUND_TOTAL, 64 KiB, 8 root-side), which the native output
    /// binds as far as the root-side and total bounds let it after the ForceRemoves it performs; then ten UpdatePartitions on
    /// distinct partitions that no selection can still take, and the two SetParameters that never bind with others.
    function _nativeQueueFull() internal {
        for (uint64 i = 0; i < 4; ++i) {
            _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(3 + 4 * i)));
        }
        _bindSixteenMax(address(_maxNext()));
        uint64[] memory extra = _queueUnbindable();
        _passDelays();
        for (uint64 i = 1; i <= 4; ++i) {
            vr.execute(i);
        }
        _executeFull(extra);
    }

    /// @dev Queues ten UpdatePartitions on distinct partitions after _bindSixteenMax's sixteen: once Scheduled no selection can
    /// still take them (the 16-change and 8-root-side bounds are full). Two SetParameters fill the pending queue.
    function _queueUnbindable() internal returns (uint64[] memory extra) {
        extra = new uint64[](12);
        extra[10] = _queue(VRC.K_SET_PARAMETERS, _timingPayload(800, 400, 10_000, 18_000));
        extra[11] = _queue(VRC.K_SET_PARAMETERS, _timingPayload(800, 300, 10_000, 18_000));
        for (uint256 i = 0; i < 10; ++i) {
            extra[i] = _queue(
                VRC.K_UPDATE_PARTITION,
                abi.encode(
                    uint32(100 + i),
                    abi.encodePacked(uint8(0x80), uint8(100 + i)),
                    keccak256(abi.encode("extra", i)),
                    new bytes(32)
                )
            );
        }
    }

    function _executeFull(uint64[] memory extra) internal {
        // The two SetParameters stay Queued: a Scheduled one would take the block of the module failure that starts a repair.
        for (uint256 i = 0; i + 2 < extra.length; ++i) {
            vr.execute(extra[i]);
        }
        assertEq(vr.pendingChanges().length, VRC.MAX_PENDING_CHANGES, "the pending queue is full");
    }

    /// @dev The full queue of _nativeQueueFull with the four ForceRemoves overdue and the work clock fresh: the ForceRemoves are
    /// scheduled first and age past the stall deadline (a ForceRemove ages by its own scheduledAt), then the 28 other changes are
    /// scheduled, which starts the work clock. The next election's `watch` scans the whole queue and tests each overdue ForceRemove's
    /// feasibility in pending order.
    function _stallQueue(address nextModule) internal {
        uint64[4] memory fr;
        for (uint64 i = 0; i < 4; ++i) {
            fr[i] = _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(3 + 4 * i)));
        }
        _passDelays();
        for (uint256 i = 0; i < 4; ++i) {
            vr.execute(fr[i]);
        }
        uint64 d = vr.activeModule().stallDeadline;
        _advance(d + 1, d + 1);
        _bindSixteenMax(nextModule);
        uint64[] memory extra = _queueUnbindable();
        _passDelays();
        _executeFull(extra);
    }

    /// @dev _stallQueue's queue with the four ForceRemoves last in pending order (sol, ureth #139 r2): the 28 other changes are queued
    /// first but scheduled only after the ForceRemoves have aged past the stall deadline (progress only; the clock moves one second so
    /// the activations' times stay ahead), so the work clock is fresh and `watch` reads all 28 before it reaches the ForceRemoves.
    function _stallQueueTail(address nextModule) internal {
        (uint64[] memory bound,) = _queueSixteenMax(nextModule);
        uint64[] memory extra = _queueUnbindable();
        uint64[4] memory fr;
        for (uint64 i = 0; i < 4; ++i) {
            fr[i] = _queue(VRC.K_FORCE_REMOVE, abi.encode(uint64(3 + 4 * i)));
        }
        _passDelays();
        for (uint256 i = 0; i < 4; ++i) {
            vr.execute(fr[i]);
        }
        uint64 d = vr.activeModule().stallDeadline;
        _advance(d + 1, 1);
        for (uint256 i = 0; i < 16; ++i) {
            vr.execute(bound[i]);
        }
        _executeFull(extra);
        uint64[] memory pending = vr.pendingChanges();
        assertEq(pending[pending.length - 1], fr[3], "the ForceRemoves are last in pending order");
    }

    /// @dev The custody repair path at its worst search (native-worst's search in a custody generation, the queue full): 16 members, four
    /// ForceRemove candidates through the full trial search among 32 Scheduled changes, the module Faulted by a reverting elect in an
    /// earlier block; the native output performs three removals and binds them with 13 more changes. With
    /// a standing custody VR runs the native output as a contained step (CAP_ELECT plus NATIVE_VR_GAS); the custody's reserveNative is
    /// called with its whole CAP_ELECT and burns it down to NATIVE_CUSTODY_LEAVE before returning the lots, and the 13-member native
    /// output captures each member's current standing offer.
    function test_standingNativeWorst() public {
        _configure();
        if (!isStanding) return;
        _begin("standing-native-worst");
        _coldElect = true;
        _custodyGeneration16();
        _nativeQueueFull();
        module.setMode(S_ELECT, M_REVERT);
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        custody.setGrief(true, NATIVE_CUSTODY_LEAVE);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertTrue(vr.output(rid).native);
        assertEq(vr.output(rid).members.length, 13);
        assertEq(
            vr.output(rid).changes.length, 16, "the three performed ForceRemoves and 13 others"
        );
        assertTrue(custody.reservations(rid) != 0, "the custody reserved the lots");
        assertTrue(_roster(rid) != 0);
        _custodyUsedItsCap();
        _nativeWorkFits(_electGas);
    }

    /// @dev The custody repair path at its legal maximum: 16 members and the pending queue full (_nativeQueueFull: four ForceRemove
    /// candidates and 28 other Scheduled changes) under a continuity budget no removal passes (maxM 1, distance 1/100), so all 16 trials
    /// run, the native output keeps all 16 members and binds 16 changes (8 root-side, 64 KiB of payload), measured cold: 16 lots from the custody (its whole CAP_ELECT, burnt down to NATIVE_CUSTODY_LEAVE), 16 standing captures and the
    /// roster.
    function test_standingNativeFull() public {
        _configure();
        if (!isStanding) return;
        _begin("standing-native-full");
        _coldElect = true;
        contMaxM = 1;
        contDistNum = 1;
        contDistDen = 100;
        _custodyGeneration16();
        _nativeQueueFull();
        module.setMode(S_ELECT, M_REVERT);
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        custody.setGrief(true, NATIVE_CUSTODY_LEAVE);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertTrue(vr.output(rid).native);
        assertEq(vr.output(rid).members.length, 16);
        assertEq(
            vr.output(rid).changes.length,
            16,
            "sixteen of the 28 other changes; no ForceRemove performed"
        );
        assertTrue(custody.reservations(rid) != 0, "the custody reserved the lots");
        assertTrue(_roster(rid) != 0);
        _custodyUsedItsCap();
        _nativeWorkFits(_electGas);
    }

    /// @dev The custody repair path's whole contained budget: standing-native-full's state (the queue full) with a custody whose reserveNative burns
    /// everything it is forwarded and runs out of gas itself (a failing custody, not one answering within its cap). The call reverts, so
    /// VR's step reverts (no reservation, nativeAttempt unchanged), the hook answers NoCandidate and the module stays Faulted: the elect
    /// hook spends its full native step budget (CAP_ELECT and NATIVE_VR_GAS with the inner and outer reserves).
    function test_standingNativeExhausted() public {
        _configure();
        if (!isStanding) return;
        _begin("standing-native-exhausted");
        contMaxM = 1;
        contDistNum = 1;
        contDistDen = 100;
        _custodyGeneration16();
        _nativeQueueFull();
        module.setMode(S_ELECT, M_REVERT);
        assertEq(_elect(), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.health(), VRC.FAULTED);
        custody.setGrief(true, 0);
        _advance(VRC.MIN_EPOCH_GAP, 1);
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_NO_CANDIDATE);
        assertEq(vr.openOutput(), bytes32(0));
        assertEq(vr.health(), VRC.FAULTED);
    }

    /// @dev The election that first stalls the module and repairs in the same call (every build; with a standing custody the repair is
    /// the contained custody step). A Healthy 16-member generation whose members 3, 7 and 11 weigh 20 and the others 1 (removing one moves the weight distance 2 x 20/73 past the budget of 1/2), with the queue
    /// of _stallQueue: the work clock is fresh, so `watch` reaches the overdue ForceRemoves and tests them in pending order. Removing a
    /// heavy member fails continuity and removing member 15 passes, so it runs all four feasibility tests before it marks the module
    /// Stalled; the same call then runs the native repair (the custody, in a standing generation, using its whole CAP_ELECT).
    function test_nativeStall() public {
        _begin("native-stall");
        _nativeStall(false);
    }

    /// @dev native-stall with the four ForceRemoves last in pending order (_stallQueueTail): `watch` reads the 28 other Scheduled
    /// changes before it reaches them (sol, ureth #139 r2).
    function test_nativeStallTail() public {
        _begin("native-stall-tail");
        _nativeStall(true);
    }

    function _nativeStall(bool tail) internal {
        _coldElect = true;
        for (uint256 i = 0; i < 16; ++i) {
            genesisWeights.push(i == 2 || i == 6 || i == 10 ? 20 : 1);
        }
        if (isStanding) _custodyGeneration16();
        else _mockGenesis(16, 1, 16, 16);
        if (tail) _stallQueueTail(address(_maxNext()));
        else _stallQueue(address(_maxNext()));
        if (isStanding) custody.setGrief(true, NATIVE_CUSTODY_LEAVE);
        _openBlock();
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(_runBlock(H), VRC.ELECT_RESERVED);
        bytes32 rid = vr.openOutput();
        assertTrue(vr.output(rid).native, "the same call repaired natively");
        assertEq(vr.output(rid).members.length, 15, "member 15 removed");
        if (isStanding) {
            assertTrue(custody.reservations(rid) != 0);
            _custodyUsedItsCap();
        }
    }

    /// @dev The module path after the most expensive `watch` that does not stall (every build): elect-max's maximum compound election
    /// (16 members, the module's elect and outputOf burning their caps, 16 bound changes) after a `watch` that scans the full queue of
    /// _stallQueue and tests all four overdue ForceRemoves, none of which passes the narrowed continuity budget (maxM 1, distance
    /// 1/100). Healthy.
    function test_watchElectMax() public {
        _begin("watch-elect-max");
        _maxBounds(module);
        _mockGenesis(16, 1, 16, 16);
        _narrowContinuity(1, 1, 100);
        MockModule next = _maxNext();
        _occupyActivations(60);
        _stallQueue(address(next));
        module.setMembers(vr.committee());
        module.setMode(S_ELECT, M_GRIEF);
        module.setMode(S_OUTPUT, M_GRIEF);
        module.setGriefLeave(700_000);
        module.setElect(VRC.ELECT_RESERVED, true, _rid("R"));
        _openBlock();
        assertEq(_runBlock(H), VRC.ELECT_RESERVED);
        assertEq(vr.health(), VRC.HEALTHY, "no ForceRemove is feasible: no stall");
        assertEq(vr.openOutput(), _rid("R"));
        assertEq(vr.output(_rid("R")).members.length, 16);
        assertEq(vr.output(_rid("R")).changes.length, 16);
    }

    /// @dev The standing records batch at its largest (standing generations only): after the custody's module has switched to a
    /// foreign module A, a switch from A to a third module B. The custody (holder 0) takes the whole H-record batch at CAP_RECORD per
    /// record, and both modules take their segments (A through the Boundary, B the rest: H records together), with every switch
    /// callback at its cap: the batch rule's combined requirement with no segment skipped. The Ack and the Boundary of A's 16-member
    /// output R (SetModule B and 15 largest-payload changes) are in the batch, at the start, the middle or the end.
    function test_standingForeignFirst() public {
        _begin("standing-foreign-first");
        _mixedForeign(0, false, false);
    }

    function test_standingForeignMiddle() public {
        _begin("standing-foreign-middle");
        _mixedForeign((H - 2) / 2, false, false);
    }

    function test_standingForeignLast() public {
        _begin("standing-foreign-last");
        _mixedForeign(H - 2, false, false);
    }

    /// @dev The split pair: R's Ack applied in an earlier block, the batch its Boundary and H - 1 ordinary records, so A's segment is
    /// the Boundary alone and B takes H - 1. It also bounds the custody module's own split first switch (the custody and the new
    /// module's H - 1, without A's one-record segment).
    function test_standingForeignSplit() public {
        _begin("standing-foreign-split");
        _mixedForeign(0, true, false);
    }

    /// @dev standing-foreign-split with staged standing consent (sol, ureth #139 r2): every member has staged a standing re-offer
    /// (same keys and node IDs, a new payee, as in standing-ready-boundary) and A's output R captures all 16, so the switching Boundary
    /// also installs the offers and clears 16 staged offers and staged bindings.
    function test_standingForeignSplitStaged() public {
        _begin("standing-foreign-split-staged");
        _mixedForeign(0, true, true);
    }

    /// @dev Narrows the generation's continuity budget (V+24: maxM, distNum, distDen, then maxGas) in storage, on every build (the
    /// non-standing mock genesis takes VRBase's budget).
    function _narrowContinuity(uint64 maxM, uint64 num, uint64 den) internal {
        bytes32 slot = bytes32(uint256(VRC.NAMESPACE) + 24);
        uint256 w = uint256(vm.load(VR_ADDR, slot));
        w = ((w >> 192) << 192) | (uint256(den) << 128) | (uint256(num) << 64) | uint256(maxM);
        vm.store(VR_ADDR, slot, bytes32(w));
    }

    function _mixedForeign(uint256 beforeBoundary, bool split, bool staged) internal {
        _configure();
        if (!isStanding) return;
        _maxBounds(module);
        _custodyGeneration16();
        // A: the custody's module switches to a foreign module first
        MockModule a = _maxNext();
        uint64 away = _queueScheduled(
            VRC.K_SET_MODULE, abi.encode(MOCK_NEXT_ADDR, MOCK_NEXT_ADDR.codehash, bytes(""))
        );
        module.setMembers(vr.committee());
        bytes32 r0 = _rid("away");
        assertEq(_moduleReserve(r0, true), VRC.ELECT_RESERVED);
        _acknowledge(r0, 0);
        assertEq(_changeState(away), VRC.CH_ACTIVE);
        assertEq(vr.activeModule().module, MOCK_NEXT_ADDR);
        module = a; // the helpers drive A from here
        // B: a third module, with adoption and its own liability holder
        MockModule b = _mockAt(MOCK_THIRD_ADDR, keccak256("unicity.vr.third"));
        deployCodeTo("VRMocks.sol:MockHolder", HOLDER_ADDR);
        b.setCaps(VRC.CAP_ADOPTION_CHECK | VRC.CAP_LIABILITY_HOLDER);
        b.setHolder(HOLDER_ADDR);
        _maxBounds(b);
        _occupyActivations(60);
        _bindSixteenMax(address(b));
        _occupyPending();
        bytes32 r = _rid("R");
        if (staged) {
            for (uint64 id = 1; id <= 16; ++id) {
                IdentityView memory v = vr.identity(id);
                _offerStanding(id, keysOf[id], address(uint160(0xF000 + id)), v.generation + 1);
            }
            a.setMembers(_stagedMembers());
        } else {
            a.setMembers(vr.committee());
        }
        assertEq(_moduleReserve(r, true), VRC.ELECT_RESERVED);
        a.clearLog();
        a.setGriefLeave(20_000);
        a.setMode(S_RECORDS, M_GRIEF);
        a.setMode(S_RESOLVED, M_GRIEF);
        a.setMode(S_DETACH, M_GRIEF);
        b.setMode(S_ATTACH, M_GRIEF);
        b.setMode(S_ADOPT, M_GRIEF);
        b.setMode(S_RECORDS, M_GRIEF);
        b.setGriefLeave(60_000);
        custody.setGrief(true, 60_000);
        if (split) {
            _recAck(r);
            _applyAll();
            a.clearLog();
        }
        _openBlock();
        uint64 base = seal.recordCount();
        for (uint256 i; i < beforeBoundary; ++i) {
            _filler(i);
        }
        if (!split) _recAck(r);
        _recBoundary(r, _nextEpoch(), false, 0);
        uint256 ordinary = split ? H - 1 : H - 2;
        for (uint256 i = beforeBoundary; i < ordinary; ++i) {
            _filler(i);
        }
        _runBlock(H);
        assertEq(vr.recordCursor(), base + H);
        assertEq(_state(r), VRC.OUT_ACKNOWLEDGED);
        assertEq(vr.activeModule().module, MOCK_THIRD_ADDR, "switched from A to B");
        assertEq(vr.health(), VRC.HEALTHY, "every callback answered at its maximum cap");
        assertEq(custody.cursor(), base + H, "the custody took the whole batch");
        assertEq(a.log(0), "onResolved:1", "R resolves at its Boundary");
        uint256 through = beforeBoundary + (split ? 1 : 2);
        assertEq(
            a.log(1),
            string.concat("onRecords:", vm.toString(base), ":", vm.toString(through)),
            "A's segment runs through the Boundary"
        );
        assertEq(a.log(2), "detach");
        assertEq(b.log(0), "attach");
        if (through < H) {
            assertEq(
                b.log(1),
                string.concat(
                    "onRecords:", vm.toString(base + through), ":", vm.toString(H - through)
                ),
                "B gets the rest"
            );
        }
        if (staged) {
            for (uint64 id = 1; id <= 16; ++id) {
                VRLayout.ConsentState memory st = VRStandingFacet(VR_ADDR).standingState(id);
                assertEq(st.staged, 0, "the Boundary cleared the staged offer");
                assertEq(vr.identity(id).stagedRef, bytes32(0), "and the staged binding");
            }
        }
    }

    /// @dev Returning to the custody's module after a foreign epoch is refused before the pointer moves (not a fixture scenario: no
    /// hook block). A custody generation switches to a foreign module (its own records only; the custody skips its Ack and keeps its
    /// last known assignment), whose output is installed at a foreign Boundary. A SetModule back to holder 0's module, bound to the
    /// foreign module's next output, is rejected AdoptionNotReady at that output's Boundary: the foreign module keeps the pointer,
    /// health stays Healthy, the epoch completes, and the next epoch completes under the foreign module too.
    function test_standingReturnToTheCustodyModuleIsRefused() public {
        _configure();
        if (!isStanding) return;
        _begin("standing-return-refused");
        _custodyGeneration16();
        MockModule foreign = _mockAt(MOCK_NEXT_ADDR, keccak256("unicity.vr.foreign"));
        foreign.setCaps(0);
        uint64 away = _queueScheduled(
            VRC.K_SET_MODULE, abi.encode(MOCK_NEXT_ADDR, MOCK_NEXT_ADDR.codehash, bytes(""))
        );
        module.setMembers(vr.committee());
        bytes32 r1 = _rid("away");
        assertEq(_moduleReserve(r1, true), VRC.ELECT_RESERVED);
        assertEq(vr.output(r1).changes.length, 1);
        _acknowledge(r1, 0);
        assertEq(_changeState(away), VRC.CH_ACTIVE);
        assertEq(vr.activeModule().module, MOCK_NEXT_ADDR, "switched away");
        assertEq(vr.health(), VRC.HEALTHY);

        // a foreign epoch: the foreign module's output, installed at its Boundary
        foreign.setMembers(vr.committee());
        bytes32 r2 = _rid("foreign");
        foreign.setElect(VRC.ELECT_RESERVED, true, r2);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        foreign.setElect(VRC.ELECT_NOT_DUE, false, 0);
        _acknowledge(r2, 0);
        assertEq(vr.lastAcked(), r2);

        // the switch back to holder 0's module, bound to the foreign module's next output
        uint64 back =
            _queueScheduled(VRC.K_SET_MODULE, abi.encode(MOCK_ADDR, MOCK_ADDR.codehash, bytes("")));
        bytes32 r3 = _rid("back");
        foreign.setMembers(vr.committee());
        foreign.setElect(VRC.ELECT_RESERVED, true, r3);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        foreign.setElect(VRC.ELECT_NOT_DUE, false, 0);
        assertEq(vr.output(r3).changes.length, 1, "the switch back is bound");
        module.clearLog();
        _acknowledge(r3, 0);
        assertEq(_changeState(back), VRC.CH_REJECTED);
        assertEq(vr.change(back).rejectReason, VRC.R_ADOPTION_NOT_READY);
        assertEq(vr.activeModule().module, MOCK_NEXT_ADDR, "the pointer never moved");
        assertEq(vr.health(), VRC.HEALTHY);
        assertEq(vr.lastAcked(), r3, "the epoch completed");
        assertEq(module.logLength(), 0, "holder 0's module was never called");

        // and the next epoch completes under the foreign module
        bytes32 r4 = _rid("after");
        foreign.setMembers(vr.committee());
        foreign.setElect(VRC.ELECT_RESERVED, true, r4);
        assertEq(_elect(), VRC.ELECT_RESERVED);
        _acknowledge(r4, 0);
        assertEq(vr.lastAcked(), r4);
        assertEq(vr.health(), VRC.HEALTHY);
    }

    // =============================================================================================
    // fault attribution through public transactions after the hooks
    // =============================================================================================

    /// @dev An asynchronous output: the hook's election reserves R without publishing it (the module is Pending). Public transactions
    /// in the same block: one that calls publish 100 times (each Pending, the lock taken and cleared 100 times in one transaction);
    /// a publish with too little gas for its contained step (BudgetShort revert); the module turning Ready; and one transaction that
    /// first makes a short publish (refused inside the transaction) and then a funded one, which publishes. Health stays Healthy
    /// throughout: no early, short or refused publish is a fault.
    function test_publishTrace() public {
        _begin("publish-trace");
        _mockGenesis(5, 1, 5, 16);
        deployCodeTo("VRHookState.t.sol:PublishDriver", DRIVER_ADDR);
        bytes32 rid = _rid("R");
        module.setElect(VRC.ELECT_RESERVED, false, rid);
        module.setOutputStatus(VRC.STATUS_PENDING);
        _queueTx(DRIVER_ADDR, abi.encodeCall(PublishDriver.early, (rid, 100)), 20_000_000);
        _queueTx(VR_ADDR, abi.encodeCall(vr.publish, (rid)), 250_000);
        _queueTx(MOCK_ADDR, abi.encodeCall(MockModule.setOutputStatus, (VRC.STATUS_READY)), 100_000);
        _queueTx(DRIVER_ADDR, abi.encodeCall(PublishDriver.shortThenPublish, (rid)), 10_000_000);
        _openBlock();
        if (isStanding) {
            // A standing generation publishes only in the reserving call (VR refuses an asynchronous reservation): the elect step
            // fails, the module is Faulted and R is never reserved, so every publish of it answers NotMine.
            assertEq(_runBlock(H), VRC.ELECT_NO_CANDIDATE);
            assertEq(vr.health(), VRC.FAULTED);
            assertEq(_state(rid), VRC.OUT_NONE);
            assertFalse(_txs[0].success, "the first publish answers NotMine, not Pending");
            assertTrue(_txs[1].success, "NotMine");
            assertTrue(_txs[2].success);
            assertFalse(_txs[3].success, "the short publish is not refused: NotMine");
            assertEq(PublishDriver(DRIVER_ADDR).pendingSeen(), 0);
            return;
        }
        assertEq(_runBlock(H), VRC.ELECT_RESERVED);
        assertTrue(_txs[0].success, "100 early publishes");
        assertFalse(_txs[1].success, "the low-gas publish reverts BudgetShort");
        assertTrue(_txs[2].success);
        assertTrue(_txs[3].success, "short then funded, in one transaction");
        PublishDriver d = PublishDriver(DRIVER_ADDR);
        assertEq(d.pendingSeen(), 100);
        assertTrue(d.shortRefused());
        assertTrue(d.published());
        assertEq(_state(rid), VRC.OUT_PUBLISHED);
        assertEq(vr.health(), VRC.HEALTHY);
    }
}

interface IStanding {
    function standingEnabled() external view returns (bool);
}

/// @notice The public caller of the publish trace (test only, at 0xc0de6): it records what VR answered.
contract PublishDriver {
    address internal constant VR = address(uint160((uint256(0xff) << 152) | 0x03));
    uint256 public pendingSeen;
    bool public shortRefused;
    bool public published;

    function early(bytes32 rid, uint256 n) external {
        for (uint256 i = 0; i < n; ++i) {
            require(IVR(VR).publish(rid) == VRC.PUB_PENDING, "not pending");
            ++pendingSeen;
        }
    }

    function shortThenPublish(bytes32 rid) external {
        try IVR(VR).publish{gas: 300_000}(rid) returns (uint8) {
            revert("a short publish went through");
        } catch (bytes memory err) {
            require(bytes4(err) == bytes4(keccak256("BudgetShort(uint8)")), "not BudgetShort");
            shortRefused = true;
        }
        require(IVR(VR).publish(rid) == VRC.PUB_PUBLISHED, "not published");
        published = true;
    }
}
