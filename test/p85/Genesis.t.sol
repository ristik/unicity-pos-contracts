// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {P85Base} from "./P85Base.sol";
import {PosFactory} from "../../src/p85/PosFactory.sol";
import {StakeCustody} from "../../src/p85/StakeCustody.sol";
import {CustodyStorage} from "../../src/p85/CustodyStorage.sol";
import {CustodyGenesis} from "../../src/p85/CustodyGenesis.sol";
import {ElectionPolicy, ElectionStorage} from "../../src/p85/ElectionPolicy.sol";
import {Evidence} from "../../src/p85/Evidence.sol";
import {QualitySelectionEngine} from "../../src/p85/quality/QualitySelection.sol";
import {EligibilityReader} from "../../src/p85/EligibilityReader.sol";
import {FixedPolicy} from "../../src/p85/FixedPolicy.sol";
import {GovernanceParams} from "../../src/p85/GovernanceParams.sol";
import {RewardPool} from "../../src/p85/RewardPool.sol";
import {PolicyBounds} from "../../src/p85/PolicyBounds.sol";
import {
    Policy,
    Limits,
    Manifest,
    CustodyConfig,
    GenesisAssignment,
    GenesisIdentity,
    Delegation
} from "../../src/p85/P85Types.sol";

/// @dev Deployments go through an external call so that vm.expectRevert applies to a real call
/// frame (a bare `new` that does not revert would leave the expectation silently unchecked).
contract Deployer {
    uint8 internal nonce = 1; // a contract's CREATE nonce starts at one

    /// @dev Deploys fresh modules constructed with the factory's address, then the factory itself.
    function factory(PosFactory.Config calldata c) external payable returns (address) {
        PosFactory.Config memory m = c;
        address f = address(
            uint160(
                uint256(
                    keccak256(
                        abi.encodePacked(bytes1(0xd6), bytes1(0x94), address(this), nonce + 6)
                    )
                )
            )
        );
        m.custody = address(new StakeCustody(f, address(new CustodyGenesis(f))));
        m.election = address(new ElectionPolicy(f));
        m.evidence = address(new Evidence(f));
        m.selection = address(new QualitySelectionEngine());
        m.reader = address(new EligibilityReader(m.custody, m.evidence));
        nonce += 7; // the genesis implementation, three modules, the engine, the reader, the factory
        return address(new PosFactory{value: msg.value}(m));
    }

    function policy(Policy calldata p) external returns (address) {
        nonce += 1;
        return address(new FixedPolicy(p, 1_800, 1_800));
    }

    function policyWith(Policy calldata p, uint64 reportWindow, uint64 settlementMargin)
        external
        returns (address)
    {
        nonce += 1;
        return address(new FixedPolicy(p, reportWindow, settlementMargin));
    }
}

contract GenesisTest is P85Base {
    Deployer internal deployer = new Deployer();

    function test_genesisStateIsComplete() public {
        assertTrue(custody.initialized());
        assertEq(custody.nextStakingID(), N_GENESIS);
        assertEq(custody.manifestHash(), factory.MANIFEST_HASH());
        assertEq(election.manifestHash(), factory.MANIFEST_HASH());
        assertEq(evidence.manifestHash(), factory.MANIFEST_HASH());
        assertEq(custody.lastAckedAssignment(), GENESIS_ASSIGNMENT);
        for (uint256 i; i < N_GENESIS; ++i) {
            uint64 id = gid(i);
            (address owner, address wd, bytes32 rootHash,, uint64 gen,, uint32 open,,) =
                custody.positions(id);
            assertEq(owner, vm.addr(ownerPk(i)));
            assertEq(wd, vm.addr(wdPk(i)));
            assertEq(rootHash, keccak256(compressed(rootPk(i))));
            assertEq(gen, 1);
            assertEq(open, 1);
            (bytes32 asg,,, uint64 weight,,,, address payee,,) =
                custody.exposures(genesisExposure(i));
            assertEq(asg, GENESIS_ASSIGNMENT);
            assertEq(weight, 10);
            assertEq(payee, vm.addr(payeePk(i)));
            assertTrue(election.isIndexed(id));
            (uint64 lotOwner,, uint128 initial, uint128 remaining,, uint8 cat,, uint32 refs,,,,,) =
                custody.lots(i + 1);
            assertEq(lotOwner, id);
            assertEq(initial, GENESIS_BOND);
            assertEq(remaining, GENESIS_BOND);
            assertEq(cat, 2, "genesis lot is encumbered by the genesis exposure");
            assertEq(refs, 1);
        }
        assertEq(election.liveCount(), N_GENESIS);
        assertEq(custody.totalEncumbered(), N_GENESIS * GENESIS_BOND);
        assertEq(address(custody).balance, N_GENESIS * GENESIS_BOND);
        assertConserved();
    }

    function test_genesisEvmKeysAreTombstonedAsEvmRole() public {
        for (uint256 i; i < N_GENESIS; ++i) {
            (uint64 id, uint8 role) = custody.keyOwner(keccak256(compressed(evmPk(i))));
            assertEq(id, gid(i));
            assertEq(role, 2);
            (id, role) = custody.keyOwner(keccak256(compressed(rootPk(i))));
            assertEq(id, gid(i));
            assertEq(role, 1);
        }
    }

    // --- initializer gates, each isolated ----------------------------------------------------------

    function test_custodyInitializeOnlyByFactory() public {
        CustodyConfig memory c;
        vm.expectRevert(CustodyStorage.NotFactory.selector);
        custody.initialize(bytes32(0), c);
    }

    function test_custodyInitializeCannotRunTwice() public {
        CustodyConfig memory c;
        vm.prank(address(factory));
        vm.expectRevert(CustodyStorage.AlreadyInitialized.selector);
        custody.initialize(bytes32(0), c);
    }

    function test_seedGenesisOnlyByFactory() public {
        vm.expectRevert(CustodyStorage.NotFactory.selector);
        custody.seedGenesis(address(1), address(2), "", "", address(3), bytes32(0), bytes32(0), 0);
    }

    function test_seedGenesisAfterSealReverts() public {
        vm.prank(address(factory));
        vm.expectRevert(CustodyStorage.NotInitialized.selector);
        custody.seedGenesis(address(1), address(2), "", "", address(3), bytes32(0), bytes32(0), 0);
    }

    function test_sealGenesisOnlyByFactoryAndOnce() public {
        vm.expectRevert(CustodyStorage.NotFactory.selector);
        custody.sealGenesis();
        vm.prank(address(factory));
        vm.expectRevert(CustodyStorage.NotInitialized.selector);
        custody.sealGenesis();
    }

    function test_electionAndEvidenceInitializeOnlyOnceByFactory() public {
        Manifest memory m;
        m.election = address(election);
        m.evidence = address(evidence);
        vm.expectRevert(ElectionStorage.NotFactory.selector);
        election.initialize(bytes32(0), m);
        vm.expectRevert(Evidence.NotFactory.selector);
        evidence.initialize(bytes32(0), m);
        vm.startPrank(address(factory));
        vm.expectRevert(ElectionStorage.AlreadyInitialized.selector);
        election.initialize(bytes32(0), m);
        vm.expectRevert(Evidence.AlreadyInitialized.selector);
        evidence.initialize(bytes32(0), m);
        vm.stopPrank();
    }

    function test_electionInitializeRejectsForeignManifest() public {
        ElectionPolicy fresh = new ElectionPolicy(address(this));
        Manifest memory m; // m.election is not this contract
        vm.expectRevert(ElectionStorage.ManifestMismatch.selector);
        fresh.initialize(bytes32(0), m);
    }

    function test_electionRefusesAReaderWiredToOtherModules() public {
        ElectionPolicy fresh = new ElectionPolicy(address(this));
        Manifest memory m;
        m.election = address(fresh);
        m.custody = address(custody);
        m.evidence = address(evidence);
        m.roots = address(roots);
        m.selection = address(new QualitySelectionEngine());
        m.electionParams = _electionParams();
        m.limits = Limits({vMax: 128, lMax: 8, rMax: 4, maxBatch: 32});
        m.reader = address(new EligibilityReader(address(evidence), address(custody))); // swapped
        vm.expectRevert(ElectionStorage.InvalidParams.selector);
        fresh.initialize(bytes32(0), m);
        m.reader = address(new EligibilityReader(address(custody), address(roots))); // swapped evidence
        vm.expectRevert(ElectionStorage.InvalidParams.selector);
        fresh.initialize(bytes32(0), m);
        m.reader = address(new EligibilityReader(address(roots), address(evidence))); // swapped custody only
        vm.expectRevert(ElectionStorage.InvalidParams.selector);
        fresh.initialize(bytes32(0), m);
        m.reader = address(0xdead); // no code
        vm.expectRevert(ElectionStorage.InvalidParams.selector);
        fresh.initialize(bytes32(0), m);
    }

    /// @dev The committee ceiling is 16 (bft-core `ElectMaxCommittee`, the registry's member ceiling): initialisation refuses nMax 17 directly, not
    /// only through a bytecode fixture, and accepts 16.
    function test_electionRefusesACommitteeCeilingAboveSixteen() public {
        ElectionPolicy fresh = new ElectionPolicy(address(this));
        Manifest memory m;
        m.election = address(fresh);
        m.custody = address(custody);
        m.evidence = address(evidence);
        m.roots = address(roots);
        m.selection = address(new QualitySelectionEngine());
        m.limits = Limits({vMax: 128, lMax: 8, rMax: 4, maxBatch: 32});
        m.reader = address(new EligibilityReader(address(custody), address(evidence)));
        m.electionParams = _electionParams();
        m.electionParams.nTarget = 16;
        m.electionParams.nMax = 17; // the only thing wrong with this manifest (16 is accepted below)
        vm.expectRevert(ElectionStorage.InvalidParams.selector);
        fresh.initialize(bytes32(0), m);
        m.electionParams.nMax = 16;
        fresh.initialize(bytes32(0), m);
        assertEq(fresh.vMax(), 128);
    }

    /// N is a uint16 in the roots' signing configuration and G must name a root genesis: each defect alone is refused, and the extreme valid values are accepted.
    function test_evidenceRefusesAnUnsignableRootConfigAtSetup() public {
        Evidence fresh = new Evidence(address(this));
        Manifest memory m;
        m.evidence = address(fresh);
        m.policySource = address(new FixedPolicy(_defaultPolicy(), 1_800, 1_800));
        m.rootNetwork = uint64(type(uint16).max) + 1;
        m.rootGenesis = keccak256("g");
        vm.expectRevert(Evidence.BadRootConfig.selector);
        fresh.initialize(bytes32(0), m);
        m.rootNetwork = 5;
        m.rootGenesis = bytes32(0);
        vm.expectRevert(Evidence.BadRootConfig.selector);
        fresh.initialize(bytes32(0), m);
        m.rootNetwork = type(uint16).max;
        m.rootGenesis = keccak256("g");
        fresh.initialize(bytes32(0), m);
        assertEq(fresh.rootNetwork(), type(uint16).max);
        assertEq(fresh.rootGenesis(), keccak256("g"));
    }

    function test_evidenceInitializeRejectsForeignManifest() public {
        Evidence fresh = new Evidence(address(this));
        Manifest memory m;
        vm.expectRevert(Evidence.ManifestMismatch.selector);
        fresh.initialize(bytes32(0), m);
    }

    function test_uninitializedModulesRejectEverything() public {
        StakeCustody raw =
            new StakeCustody(address(this), address(new CustodyGenesis(address(this))));
        vm.deal(address(this), 1);
        vm.expectRevert(CustodyStorage.NotInitialized.selector);
        raw.bond{value: 1}(1);
        vm.expectRevert(CustodyStorage.NotInitialized.selector);
        raw.register("", "", address(1));
        ElectionPolicy rawElection = new ElectionPolicy(address(this));
        vm.expectRevert(ElectionStorage.NotInitialized.selector);
        rawElection.syncLiveIndex(1);
        Evidence rawEvidence = new Evidence(address(this));
        uint256[] memory none = new uint256[](0);
        vm.expectRevert(Evidence.NotInitialized.selector);
        rawEvidence.settleEvidence(bytes32(0), none);
    }

    function test_factoryRejectsValueThatDiffersFromBonds() public {
        GenesisIdentity[] memory ids = new GenesisIdentity[](1);
        ids[0] = GenesisIdentity({
            owner: address(0xA1),
            withdrawal: address(0xA2),
            rootKey: compressed(rootPk(0)),
            evmKey: compressed(evmPk(0)),
            rootNodeID: bytes32(uint256(1)),
            evmNodeID: bytes32(uint256(2)),
            operatorPayee: address(0xA3),
            bond: 1_000 * UCT
        });
        PosFactory.Config memory c = _config(ids);
        vm.deal(address(this), 2_000 * UCT);
        vm.expectRevert(PosFactory.GenesisValueMismatch.selector);
        deployer.factory{value: 1_001 * UCT}(c);
    }

    function test_factoryRejectsGenesisBondBelowOneUnit() public {
        GenesisIdentity[] memory ids = new GenesisIdentity[](1);
        ids[0] = GenesisIdentity({
            owner: address(0xA1),
            withdrawal: address(0xA2),
            rootKey: compressed(rootPk(0)),
            evmKey: compressed(evmPk(0)),
            rootNodeID: bytes32(uint256(1)),
            evmNodeID: bytes32(uint256(2)),
            operatorPayee: address(0xA3),
            bond: 99 * UCT
        });
        PosFactory.Config memory c = _config(ids);
        vm.deal(address(this), 99 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 99 * UCT}(c);
    }

    /// The genesis committee's total weight (and each member's) is capped at B = 65,536 units: B itself is accepted, B + 1 is refused by the
    /// factory, and a single member above B by custody. K is never re-quantized, so the cap has to hold from the first record.
    function _atWeights(uint256 first, uint256 second)
        internal
        returns (GenesisIdentity[] memory ids)
    {
        ids = new GenesisIdentity[](2);
        uint256[2] memory w = [first, second];
        for (uint256 i; i < 2; ++i) {
            ids[i] = GenesisIdentity({
                owner: address(uint160(0xA1 + i)),
                withdrawal: address(uint160(0xB1 + i)),
                rootKey: compressed(rootPk(i)),
                evmKey: compressed(evmPk(i)),
                rootNodeID: bytes32(uint256(1 + i)),
                evmNodeID: bytes32(uint256(11 + i)),
                operatorPayee: address(uint160(0xC1 + i)),
                bond: w[i] * 100 * UCT
            });
        }
    }

    function test_genesisWeightIsCappedAtB() public {
        GenesisIdentity[] memory ids = _atWeights(40_000, 25_536); // exactly B
        vm.deal(address(this), 65_536 * 100 * UCT);
        deployer.factory{value: 65_536 * 100 * UCT}(_config(ids));

        ids = _atWeights(40_000, 25_537); // B + 1
        vm.deal(address(this), 65_537 * 100 * UCT);
        vm.expectRevert(PosFactory.GenesisWeightAboveCap.selector);
        deployer.factory{value: 65_537 * 100 * UCT}(_config(ids));

        ids = _atWeights(65_537, 1); // one member alone above B
        vm.deal(address(this), 65_538 * 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 65_538 * 100 * UCT}(_config(ids));
    }

    function _members(uint256 n) internal returns (GenesisIdentity[] memory ids) {
        ids = new GenesisIdentity[](n);
        for (uint256 i; i < n; ++i) {
            ids[i] = GenesisIdentity({
                owner: address(uint160(0xA100 + i)),
                withdrawal: address(uint160(0xB100 + i)),
                rootKey: compressed(rootPk(i)),
                evmKey: compressed(evmPk(i)),
                rootNodeID: bytes32(uint256(1 + i)),
                evmNodeID: bytes32(uint256(1_001 + i)),
                operatorPayee: address(uint160(0xC100 + i)),
                bond: 100 * UCT
            });
        }
    }

    /// @dev The reward pool settles an interval over the whole committee in one call, at most MAX_MEMBERS (16): a larger genesis committee
    /// is refused at deployment instead of leaving rewards that could never be settled.
    function test_aGenesisCommitteeOverTheRewardBoundIsRefusedAtDeployment() public {
        vm.deal(address(this), 17 * 100 * UCT);
        deployer.factory{value: 16 * 100 * UCT}(_config(_members(16)));
        vm.deal(address(this), 17 * 100 * UCT);
        vm.expectRevert(RewardPool.CommitteeTooLarge.selector);
        deployer.factory{value: 17 * 100 * UCT}(_config(_members(17)));
    }

    function test_factoryRejectsRootKeyReusedAsEvmKey() public {
        GenesisIdentity[] memory ids = new GenesisIdentity[](1);
        ids[0] = GenesisIdentity({
            owner: address(0xA1),
            withdrawal: address(0xA2),
            rootKey: compressed(rootPk(0)),
            evmKey: compressed(rootPk(0)),
            rootNodeID: bytes32(uint256(1)),
            evmNodeID: bytes32(uint256(2)),
            operatorPayee: address(0xA3),
            bond: 100 * UCT
        });
        PosFactory.Config memory c = _config(ids);
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.KeyAlreadyUsed.selector);
        deployer.factory{value: 100 * UCT}(c);
    }

    function test_factoryRejectsMalformedGenesisKeys() public {
        GenesisIdentity[] memory ids = new GenesisIdentity[](1);
        ids[0] = GenesisIdentity({
            owner: address(0xA1),
            withdrawal: address(0xA2),
            rootKey: hex"0102",
            evmKey: compressed(evmPk(0)),
            rootNodeID: bytes32(uint256(1)),
            evmNodeID: bytes32(uint256(2)),
            operatorPayee: address(0xA3),
            bond: 100 * UCT
        });
        PosFactory.Config memory c = _config(ids);
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidRootKey.selector);
        deployer.factory{value: 100 * UCT}(c);
    }

    function _oneIdentity() internal returns (GenesisIdentity[] memory ids) {
        ids = new GenesisIdentity[](1);
        ids[0] = GenesisIdentity({
            owner: address(0xA1),
            withdrawal: address(0xA2),
            rootKey: compressed(rootPk(0)),
            evmKey: compressed(evmPk(0)),
            rootNodeID: bytes32(uint256(1)),
            evmNodeID: bytes32(uint256(2)),
            operatorPayee: address(0xA3),
            bond: 100 * UCT
        });
    }

    function test_factoryRejectsEachInvalidCustodyParameter() public {
        PosFactory.Config memory c = _config(_oneIdentity());
        c.treasury = address(0);
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
        c = _config(_oneIdentity());
        c.bondUnit = 0;
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
        c = _config(_oneIdentity());
        c.limits.vMax = 0;
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
        c = _config(_oneIdentity());
        c.limits.lMax = 0;
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
        c = _config(_oneIdentity());
        c.limits.rMax = 2; // active + candidate + K needs at least three
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
        c = _config(_oneIdentity());
        c.limits.maxBatch = 0;
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
        c = _config(_oneIdentity());
        c.genesis.assignmentID = bytes32(0);
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
        // the unmodified configuration is accepted
        c = _config(_oneIdentity());
        vm.deal(address(this), 100 * UCT);
        deployer.factory{value: 100 * UCT}(c);
    }

    function test_review_factoryRejectsBatchAboveImmutableCeiling() public {
        PosFactory.Config memory c = _config(_oneIdentity());
        c.limits.maxBatch = 33;
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
    }

    function test_review_factoryRejectsVAboveImmutableCeiling() public {
        PosFactory.Config memory c = _config(_oneIdentity());
        c.limits.vMax = 129;
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
    }

    function test_review_factoryRejectsLAboveImmutableCeiling() public {
        PosFactory.Config memory c = _config(_oneIdentity());
        c.limits.lMax = 9;
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
    }

    function test_review_factoryRejectsRAboveImmutableCeiling() public {
        PosFactory.Config memory c = _config(_oneIdentity());
        c.limits.rMax = 5;
        vm.deal(address(this), 100 * UCT);
        vm.expectRevert(CustodyStorage.InvalidGenesis.selector);
        deployer.factory{value: 100 * UCT}(c);
    }

    function test_review_factoryAcceptsCeilingsAndSmallerBoundedGenesis() public {
        PosFactory.Config memory c = _config(_oneIdentity());
        vm.deal(address(this), 200 * UCT);
        deployer.factory{value: 100 * UCT}(c); // exact upper ceilings
        c.limits = Limits({vMax: 1, lMax: 1, rMax: 3, maxBatch: 1});
        deployer.factory{value: 100 * UCT}(c);
    }

    function _config(GenesisIdentity[] memory ids)
        internal
        view
        returns (PosFactory.Config memory)
    {
        return PosFactory.Config({
            custody: address(0), // the Deployer helper installs fresh modules
            election: address(0),
            evidence: address(0),
            selection: address(0),
            reader: address(0),
            network: NETWORK,
            rootNetwork: _rootNetwork(),
            rootGenesis: _rootGenesis(),
            roots: address(roots),
            treasury: treasury,
            bondUnit: uint128(100 * UCT),
            minBond: uint128(100 * UCT),
            maxVotingStake: _maxVotingStake(),
            limits: Limits({vMax: 128, lMax: 8, rMax: 4, maxBatch: 32}),
            genesis: GenesisAssignment({
                assignmentID: GENESIS_ASSIGNMENT,
                lineage: LINEAGE,
                rootEpoch: 1,
                evmEpoch: 1,
                firstRound: 1
            }),
            policy: _defaultPolicy(),
            reportWindow: 1_800,
            settlementMargin: 1_800,
            rewardRate: DEFAULT_REWARD_RATE,
            governanceAuthority: governanceAuthority,
            rewardFunding: 0,
            electionParams: _electionParams(),
            identities: ids,
            hookCaller: address(0),
            deployment: address(0)
        });
    }

    // --- policy bounds -----------------------------------------------------------------------------

    function test_policyBoundsRejectEachOutOfRangeField() public {
        Policy memory p = _defaultPolicy();
        p.penaltyBps = 201;
        vm.expectRevert(
            abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, bytes32("penaltyBps"))
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.lifetimeCapBps = 1_001;
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyBounds.PolicyOutOfBounds.selector, bytes32("lifetimeCapBps")
            )
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.bountyBps = 2_001;
        vm.expectRevert(
            abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, bytes32("bountyBps"))
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.bountyCap = 10 ether + 1;
        vm.expectRevert(
            abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, bytes32("bountyCap"))
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.evidenceWindow = 199;
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyBounds.PolicyOutOfBounds.selector, bytes32("evidenceWindow")
            )
        );
        deployer.policy(p);
        // both ends of every range
        p = _defaultPolicy();
        p.evidenceWindow = 10_001;
        p.holdNormal = 20_000;
        p.holdSuffix = 20_000;
        p.holdRetirement = 20_000;
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyBounds.PolicyOutOfBounds.selector, bytes32("evidenceWindow")
            )
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.suffixEvidenceWindow = 199;
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyBounds.PolicyOutOfBounds.selector, bytes32("suffixEvidenceWindow")
            )
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.suffixEvidenceWindow = 10_001;
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyBounds.PolicyOutOfBounds.selector, bytes32("suffixEvidenceWindow")
            )
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.holdNormal = 399;
        vm.expectRevert(
            abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, bytes32("holdNormal"))
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.holdNormal = 20_001;
        vm.expectRevert(
            abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, bytes32("holdNormal"))
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.holdSuffix = 399;
        vm.expectRevert(
            abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, bytes32("holdSuffix"))
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.holdSuffix = 20_001;
        vm.expectRevert(
            abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, bytes32("holdSuffix"))
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.holdRetirement = 399;
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyBounds.PolicyOutOfBounds.selector, bytes32("holdRetirement")
            )
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.holdRetirement = 20_001;
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyBounds.PolicyOutOfBounds.selector, bytes32("holdRetirement")
            )
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.timeFloor = 15 days + 1;
        vm.expectRevert(
            abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, bytes32("timeFloor"))
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.holdNormal = 1_000; // not strictly greater than the 1,000 evidence window
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyBounds.PolicyOutOfBounds.selector, bytes32("holdNormal<=evidence")
            )
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.holdSuffix = 1_000;
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyBounds.PolicyOutOfBounds.selector, bytes32("holdSuffix<=evidence")
            )
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.holdRetirement = 1_000;
        vm.expectRevert(
            abi.encodeWithSelector(
                PolicyBounds.PolicyOutOfBounds.selector, bytes32("holdRetirement<=evidence")
            )
        );
        deployer.policy(p);
        p = _defaultPolicy();
        p.timeFloor = 3_599;
        vm.expectRevert(
            abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, bytes32("timeFloor"))
        );
        deployer.policy(p);
    }

    function test_policyBoundsAcceptTheBoundaries() public {
        Policy memory p = _defaultPolicy();
        p.penaltyBps = 200;
        p.lifetimeCapBps = 1_000;
        p.bountyBps = 2_000;
        p.bountyCap = 10 ether;
        p.evidenceWindow = 200;
        p.suffixEvidenceWindow = 10_000;
        p.holdNormal = 400;
        p.holdSuffix = 10_001;
        p.holdRetirement = 10_001;
        p.timeFloor = 15 days;
        FixedPolicy f = FixedPolicy(deployer.policy(p));
        assertEq(f.currentPolicyID(), 1);
        assertEq(f.policyAt(1).timeFloor, 15 days);
        vm.expectRevert(FixedPolicy.UnknownPolicy.selector);
        f.policyAt(2);
    }

    // --- #1297/#1298: the report window and settlement margin ----------------------------------------

    function _refusedWith(Policy memory p, uint64 w, uint64 m, bytes32 field) internal {
        vm.expectRevert(abi.encodeWithSelector(PolicyBounds.PolicyOutOfBounds.selector, field));
        deployer.policyWith(p, w, m);
    }

    function test_bothReportProfilesAreValidPolicies() public {
        Policy memory p = _defaultPolicy();
        p.timeFloor = 3_600;
        FixedPolicy t = FixedPolicy(deployer.policyWith(p, 1_800, 1_800));
        assertEq(t.reportWindow(), 1_800);
        assertEq(t.settlementMargin(), 1_800);
        p.timeFloor = 15 days;
        FixedPolicy prod = FixedPolicy(deployer.policyWith(p, 14 days + 12 hours, 12 hours));
        assertEq(prod.reportWindow(), 14 days + 12 hours);
        assertEq(prod.settlementMargin(), 12 hours);
        assertEq(prod.policy().timeFloor, PolicyBounds.MAX_FLOOR);
    }

    function test_theTimeFloorMustCoverTheReportWindowAndTheMargin() public {
        Policy memory p = _defaultPolicy();
        p.timeFloor = 3_600;
        _refusedWith(p, 1_800, 1_801, "timeFloor<report+settlement");
        _refusedWith(p, 1_801, 1_800, "timeFloor<report+settlement");
        p.timeFloor = 15 days - 1;
        _refusedWith(p, 14 days + 12 hours, 12 hours, "timeFloor<report+settlement");
        p.timeFloor = 14 days; // leaves no room for reporting or settlement
        _refusedWith(p, 14 days + 12 hours, 12 hours, "timeFloor<report+settlement");
    }

    function test_theReportWindowAndMarginAreBounded() public {
        Policy memory p = _defaultPolicy();
        p.timeFloor = 15 days;
        _refusedWith(p, 1_799, 1_800, "reportWindow");
        _refusedWith(p, 14 days + 12 hours + 1, 1_800, "reportWindow");
        _refusedWith(p, 1_800, 1_799, "settlementMargin");
        _refusedWith(p, 1_800, 12 hours + 1, "settlementMargin");
    }

    function test_evidenceTakesTheReportWindowOfItsPolicySource() public view {
        assertEq(evidence.reportWindow(), factory.POLICY().reportWindow());
        assertEq(factory.POLICY().reportWindow(), 1_800);
    }
}
