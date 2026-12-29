// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import {P85Base} from "./P85Base.sol";
import {MockRootRecords} from "./MockRootRecords.sol";
import {StakeCustody} from "../../src/p85/StakeCustody.sol";
import {CustodyStorage} from "../../src/p85/CustodyStorage.sol";
import {CustodyGenesis} from "../../src/p85/CustodyGenesis.sol";
import {ElectionPolicy} from "../../src/p85/ElectionPolicy.sol";
import {Evidence} from "../../src/p85/Evidence.sol";
import {QualitySelectionEngine} from "../../src/p85/quality/QualitySelection.sol";
import {EligibilityReader} from "../../src/p85/EligibilityReader.sol";
import {FixedPolicy} from "../../src/p85/FixedPolicy.sol";
import {Member} from "../../src/vr/VRTypes.sol";
import {VRNativeCustody} from "../../src/vr/VRNativeCustody.sol";
import {
    Policy,
    Limits,
    Manifest,
    CustodyConfig,
    GenesisAssignment,
    GenesisIdentity,
    ReserveInput,
    ReserveMember,
    RootRecord,
    RecordKind,
    ClosureData,
    AckData,
    BoundaryData
} from "../../src/p85/P85Types.sol";

/// @notice The validator registry's view custody asks for the native repair's hook, and the hook itself: enabled, and admitting every
/// identity custody's genesis registers.
contract StandingRegistry {
    function standingEnabled() external pure returns (bool) {
        return true;
    }

    function admitsCustody(uint64, address, bytes32) external pure returns (bool) {
        return true;
    }
}

/// @notice The cross-repository consistency suite, contracts half of the native closure vector (bft-core: `xrepo/native_closure_test.go`).
///
/// `fixtures/xrepo-go-native-closure.json` is one native repair output of a validator-registry chain, published after a removal that
/// changes the retained identities' quantized weights: five holders bonded at 16,000 raw units had to be quantized to q = 8,000 each
/// (80,000 > B = 65,536); removing one leaves 64,000, under the cap, so the native output commits q = x = 16,000 to each of the four
/// it keeps. The file carries the assignment id the root derives for that output (its result's custody key), both closure digests the
/// root folds over the retained identity records, and the seven root records around it: the Closure of the genesis assignment, the Ack
/// and Boundary that install the elected primary, the Closure of the primary, the Ack and Boundary that install the native assignment
/// and the later Closure of the native assignment. The records are the root's own: the candidates are the registry's projections and
/// every acknowledgement is the production VR acknowledgement, an Ack followed by its Boundary.
///
/// This test does what the root and custody do in production, each on its own side: custody itself reserves the primary and then the
/// native output through `reserveNative`, and this test's only inputs are the file's bytes. Custody must accept every record verbatim
/// (a wrong id or digest reverts), the native assignment must close with the file's closure, the cursor must advance, and the next native
/// reservation must succeed. A one-byte change in the closure must be refused.
contract XRepoNativeClosureTest is P85Base {
    string internal constant FILE = "/test/p85/fixtures/xrepo-go-native-closure.json";

    /// @dev The file's deployment domain: the validator registry custody forms its exposure digests under. Its address is part of every
    /// digest in the file, so it is fixed here and etched with the hook's view.
    address internal VR;

    /// @dev custody's genesis identity weights are the file's raw weights: 20,000 units at the 100 UCT bond unit.
    uint256 internal constant BOND_UNIT = 100 * UCT;

    bytes32 internal result;
    bytes32 internal primaryID;
    bytes32 internal nativeID;

    function _rootNetwork() internal pure override returns (uint64) {
        return 5;
    }

    function setUp() public override {
        roots = new MockRootRecords();
        string memory json = vm.readFile(string.concat(vm.projectRoot(), FILE));
        _deployFromFile(json);
    }

    /// @dev A genesis whose identities, assignment id and network are the file's, and whose deployment domain is the file's registry:
    /// the same state the root's model of the file starts from.
    function _deployFromFile(string memory json) internal {
        assertEq(
            vm.parseJsonBytes32(json, ".deployment.networkWord"),
            NETWORK,
            "the file's network is this deployment's"
        );
        assertEq(
            vm.parseJsonUint(json, ".deployment.chainId"),
            block.chainid,
            "the file's chain id is this fork's"
        );
        VR = vm.parseJsonAddress(json, ".deployment.registry");
        vm.etch(VR, address(new StandingRegistry()).code);
        address policySource =
            address(new FixedPolicy(_defaultPolicy(), _reportWindow(), _settlementMargin()));
        custody = new StakeCustody(address(this), _genesisImpl(address(this)));
        election = new ElectionPolicy(address(this));
        evidence = new Evidence(address(this));
        GenesisIdentity[] memory ids = _fileIdentities(json);
        GenesisAssignment memory g = GenesisAssignment({
            assignmentID: vm.parseJsonBytes32(json, ".genesisAssignmentId"),
            lineage: LINEAGE,
            rootEpoch: 1,
            evmEpoch: 1,
            firstRound: 1
        });
        Manifest memory m = Manifest({
            network: NETWORK,
            chainId: block.chainid,
            custody: address(custody),
            election: address(election),
            evidence: address(evidence),
            selection: address(new QualitySelectionEngine()),
            reader: address(new EligibilityReader(address(custody), address(evidence))),
            policySource: policySource,
            roots: _recordSource(),
            treasury: treasury,
            bondUnit: uint128(BOND_UNIT),
            minBond: manualMinBond,
            maxVotingStake: _maxVotingStake(),
            limits: _manifestLimits(),
            genesis: g,
            electionParams: _electionParams(),
            rootNetwork: _rootNetwork(),
            rootGenesis: _rootGenesis(),
            identities: ids,
            hookCaller: address(0),
            deployment: VR
        });
        bytes32 h = keccak256(abi.encode(m));
        custody.initialize(
            h,
            CustodyConfig({
                network: NETWORK,
                election: address(election),
                evidence: address(evidence),
                policySource: policySource,
                roots: _recordSource(),
                treasury: treasury,
                bondUnit: uint128(BOND_UNIT),
                minBond: manualMinBond,
                limits: _manifestLimits(),
                genesis: g,
                deployment: VR
            })
        );
        uint256 total;
        for (uint256 i; i < ids.length; ++i) {
            total += ids[i].bond;
        }
        vm.deal(address(this), total);
        for (uint256 i; i < ids.length; ++i) {
            custody.seedGenesis{value: ids[i].bond}(
                ids[i].owner,
                ids[i].withdrawal,
                ids[i].rootKey,
                ids[i].evmKey,
                ids[i].operatorPayee,
                ids[i].rootNodeID,
                ids[i].evmNodeID,
                _maxVotingStake()
            );
        }
        custody.sealGenesis();
        election.initialize(h, m);
        evidence.initialize(h, m);
        assertEq(
            custody.lastAckedAssignment(), g.assignmentID, "the genesis assignment is the incumbent"
        );
    }

    /// @dev The file's identities as custody's genesis takes them, from the primary (the full committee): the records' keys, node words
    /// and payees, bonded at their raw weight, so the genesis seats hold q = x = 16,000 exactly as the root's model of the genesis does.
    function _fileIdentities(string memory json) internal returns (GenesisIdentity[] memory ids) {
        uint256 n = _count(json, ".primary.identities");
        ids = new GenesisIdentity[](n);
        for (uint256 i; i < n; ++i) {
            string memory p = _idPath(".primary", i);
            ids[i] = GenesisIdentity({
                owner: makeAddr(string.concat("native-owner-", vm.toString(i))),
                withdrawal: makeAddr(string.concat("native-withdrawal-", vm.toString(i))),
                rootKey: vm.parseJsonBytes(json, string.concat(p, "rootKey")),
                evmKey: vm.parseJsonBytes(json, string.concat(p, "evmKey")),
                rootNodeID: keccak256(
                    bytes(vm.parseJsonString(json, string.concat(p, "rootNodeId")))
                ),
                evmNodeID: keccak256(
                    bytes(vm.parseJsonString(json, string.concat(p, "evmNodeId")))
                ),
                operatorPayee: vm.parseJsonAddress(json, string.concat(p, "operatorPayee")),
                bond: vm.parseJsonUint(json, string.concat(p, "rawWeight")) * BOND_UNIT
            });
        }
    }

    function _count(string memory json, string memory prefix) internal view returns (uint256 n) {
        while (vm.keyExistsJson(json, string.concat(prefix, "[", vm.toString(n), "]"))) {
            ++n;
        }
    }

    function _idPath(string memory handoff, uint256 i) internal pure returns (string memory) {
        return string.concat(handoff, ".identities[", vm.toString(i), "].");
    }

    /// @dev The primary candidate as custody's own reservation takes it: the election result's custody key, the incumbent's lineage and
    /// epochs, and the five holders at their quantized weight q = 8,000 over the lots they bonded.
    function _reservePrimary(string memory json) internal {
        result = vm.parseJsonBytes32(json, ".primary.resultId");
        primaryID = vm.parseJsonBytes32(json, ".primary.assignmentId");
        uint256 n = _count(json, ".primary.identities");
        ReserveMember[] memory ms = new ReserveMember[](n);
        for (uint256 i; i < n; ++i) {
            string memory p = _idPath(".primary", i);
            assertEq(
                vm.parseJsonUint(json, string.concat(p, "weight")),
                8_000,
                "the elected primary commits the quantization of 80,000 raw weight"
            );
            ms[i] = ReserveMember({
                id: uint64(vm.parseJsonUint(json, string.concat(p, "id"))),
                weight: uint64(vm.parseJsonUint(json, string.concat(p, "weight"))),
                rawWeight: uint64(vm.parseJsonUint(json, string.concat(p, "rawWeight"))),
                rootKeyHash: keccak256(vm.parseJsonBytes(json, string.concat(p, "rootKey"))),
                evmKeyHash: keccak256(vm.parseJsonBytes(json, string.concat(p, "evmKey"))),
                operatorPayee: vm.parseJsonAddress(json, string.concat(p, "operatorPayee")),
                lotIDs: _lotIDs(json, p)
            });
        }
        ReserveInput memory input = ReserveInput({
            resultID: result,
            assignmentID: primaryID,
            lineage: LINEAGE, // the genesis assignment's lineage, inherited by the native output
            attempt: 5,
            rootEpoch: 2,
            evmEpoch: 2,
            incumbentAssignmentID: custody.lastAckedAssignment(),
            members: ms
        });
        vm.prank(address(election));
        custody.reserveCandidate(input);
        assertEq(asg(primaryID).state, 1, "the primary is reserved, not yet active");
    }

    /// @dev One native reservation, as VR's hook makes it: the output's result and attempt, the retained members with every lot of their
    /// open generation. Custody recomputes each member's lot digest, so the returned list is the file's exposure digest when the Go and
    /// Solidity formulas agree over the re-quantized q.
    function _reserveNative(
        string memory json,
        string memory handoff,
        bytes32 result_,
        uint64 attempt
    ) internal {
        Member[] memory ms = _members(json, handoff);
        uint256 n = ms.length;
        vm.prank(VR);
        bytes32[] memory lots = custody.reserveNative(result_, attempt, ms);
        assertEq(lots.length, n, "one lot digest per retained member");
        for (uint256 i; i < n; ++i) {
            assertEq(
                lots[i],
                vm.parseJsonBytes32(json, string.concat(_idPath(handoff, i), "exposureDigest")),
                "custody's lot digest is the one the root folded"
            );
        }
    }

    function _members(string memory json, string memory handoff)
        internal
        view
        returns (Member[] memory ms)
    {
        uint256 n = _count(json, string.concat(handoff, ".identities"));
        ms = new Member[](n);
        for (uint256 i; i < n; ++i) {
            string memory p = _idPath(handoff, i);
            ms[i] = Member({
                id: uint64(vm.parseJsonUint(json, string.concat(p, "id"))),
                generation: uint64(vm.parseJsonUint(json, string.concat(p, "generation"))),
                weight: uint64(vm.parseJsonUint(json, string.concat(p, "weight"))),
                rawWeight: uint64(vm.parseJsonUint(json, string.concat(p, "rawWeight"))),
                rootNodeWord: keccak256(
                    bytes(vm.parseJsonString(json, string.concat(p, "rootNodeId")))
                ),
                rootKeyHash: keccak256(vm.parseJsonBytes(json, string.concat(p, "rootKey"))),
                evmNodeWord: keccak256(
                    bytes(vm.parseJsonString(json, string.concat(p, "evmNodeId")))
                ),
                evmKeyHash: keccak256(vm.parseJsonBytes(json, string.concat(p, "evmKey"))),
                payee: vm.parseJsonAddress(json, string.concat(p, "operatorPayee")),
                exposureDigest: vm.parseJsonBytes32(json, string.concat(p, "exposureDigest"))
            });
        }
    }

    function _lotIDs(string memory json, string memory p)
        internal
        view
        returns (uint256[] memory ids)
    {
        uint256 n = _count(json, string.concat(p, ".lotIds"));
        ids = new uint256[](n);
        for (uint256 i; i < n; ++i) {
            ids[i] = vm.parseJsonUint(json, string.concat(p, "lotIds[", vm.toString(i), "]"));
        }
    }

    function _record(string memory json, uint256 i) internal pure returns (RootRecord memory r) {
        string memory p = string.concat(".records[", vm.toString(i), "].");
        r.index = uint64(vm.parseJsonUint(json, string.concat(p, "index")));
        r.recordID = vm.parseJsonBytes32(json, string.concat(p, "recordId"));
        r.predecessor = vm.parseJsonBytes32(json, string.concat(p, "predecessor"));
        r.kind = RecordKind(uint8(vm.parseJsonUint(json, string.concat(p, "kind"))));
        r.progress = uint64(vm.parseJsonUint(json, string.concat(p, "progress")));
        r.ucTime = uint64(vm.parseJsonUint(json, string.concat(p, "ucTime")));
        r.data = vm.parseJsonBytes(json, string.concat(p, "data"));
    }

    /// @dev Applies the file's record i verbatim, one record per call, after checking it is linked into custody's own cursor: no word is
    /// replaced and no record is re-linked.
    function _apply(string memory json, uint256 i) internal returns (RootRecord memory r) {
        r = _record(json, i);
        assertEq(r.index, i, "indexed from zero");
        assertEq(r.predecessor, custody.lastRecordID(), "linked to the record custody holds");
        assertEq(
            r.recordID,
            keccak256(abi.encode(r.index, r.predecessor, r.kind, r.progress, r.ucTime, r.data)),
            "the record id is the keccak of the record's content"
        );
        roots.pushRaw(r);
        roots.setClock(r.progress, r.ucTime);
        custody.applyRootRecords(1);
        assertEq(custody.lastRecordID(), r.recordID, "custody's cursor is at the record");
        assertEq(custody.recordCursor(), i + 1, "the cursor advanced by one");
    }

    /// @dev The file's seven records, applied in order, with the state each must leave. Returns the decoded closures of the genesis, the
    /// primary and the native assignment.
    function _history(string memory json)
        internal
        returns (ClosureData memory genesis, ClosureData memory primary, ClosureData memory native)
    {
        result = vm.parseJsonBytes32(json, ".primary.resultId");
        primaryID = vm.parseJsonBytes32(json, ".primary.assignmentId");
        nativeID = vm.parseJsonBytes32(json, ".native.assignmentId");

        // The native assignment's id is custody's own key for the output's result: if the root and custody named it differently, the
        // reservation below would reserve another assignment and the closure would find nothing to close.
        assertEq(
            keccak256(
                abi.encode(
                    VRNativeCustody.ASSIGNMENT_DOMAIN, vm.parseJsonBytes32(json, ".native.resultId")
                )
            ),
            nativeID,
            "the root's native assignment id is custody's result-derived key"
        );
        assertEq(
            keccak256(abi.encode(VRNativeCustody.ASSIGNMENT_DOMAIN, result)),
            primaryID,
            "the root's primary assignment id is custody's result-derived key"
        );

        // The genesis and the primary: custody reserves the election's candidate itself.
        _reservePrimary(json);
        // The closure of the genesis assignment: its exposure digest folds the four genesis seats, whose member digests are the VR
        // domain's exposure of the genesis result (custody's own formula).
        RootRecord memory r = _apply(json, 0);
        genesis = abi.decode(r.data, (ClosureData));
        assertEq(
            genesis.assignmentID,
            vm.parseJsonBytes32(json, ".genesisAssignmentId"),
            "the genesis closure names G"
        );
        assertTrue(asg(genesis.assignmentID).closed, "the genesis assignment closes");
        // The Ack of the primary: it names the result, not the assignment (custody derives the id from the result it reserved).
        r = _apply(json, 1);
        RootRecord memory ack = r;
        assertEq(
            abi.decode(r.data, (AckData)).resultID, result, "the Ack names the primary's result"
        );
        assertEq(custody.lastAckedAssignment(), primaryID, "custody acknowledges the primary");
        assertEq(custody.session(result).state, 2, "the primary's session is acked");
        // The Boundary of the primary: the VR generation's second record, which moves the cursor and changes nothing else. It names the
        // result the Ack completed, the epochs of the acknowledgement and the activation round of the installed assignment.
        r = _apply(json, 2);
        assertTrue(r.kind == RecordKind.Boundary, "the Ack is followed by its Boundary");
        assertEq(
            uint256(r.progress), uint256(ack.progress), "the Boundary sits at the Ack's anchor"
        );
        BoundaryData memory primaryBoundary = abi.decode(r.data, (BoundaryData));
        assertEq(primaryBoundary.resultID, result, "the Boundary names the acknowledged result");
        assertEq(
            primaryBoundary.installedRootEpoch, 2, "the primary is the handoff of root epoch 2"
        );
        assertEq(
            primaryBoundary.installedShardEpoch,
            vm.parseJsonUint(json, ".primary.evmEpoch"),
            "the file reports the EVM epoch the Boundary installs"
        );
        assertFalse(primaryBoundary.recovered, "the primary is not a recovery");
        assertEq(custody.lastAckedAssignment(), primaryID, "the Boundary changes no assignment");
        assertEq(custody.session(result).state, 2, "the Boundary changes no session");

        // The native output, through custody's real reservation, and the closure of the primary it replaces.
        uint64 cursor = custody.recordCursor();
        _reserveNative(
            json,
            ".native",
            vm.parseJsonBytes32(json, ".native.resultId"),
            uint64(vm.parseJsonUint(json, ".native.attempt"))
        );
        assertEq(custody.recordCursor(), cursor, "a reservation is not a record");
        assertEq(asg(nativeID).state, 1, "the native assignment is reserved");
        // Custody folds the two digests at reservation, over its own seats. They are the digests the root computed (the closure below
        // must be the same two words): the root's exposure fold over the re-quantized q equals custody's seat fold at reservation time.
        assertEq(
            asg(nativeID).exposureDigest,
            vm.parseJsonBytes32(json, ".closure.exposureDigest"),
            "custody's reservation fold is the root's exposure digest"
        );
        assertEq(
            asg(nativeID).keyDigest,
            vm.parseJsonBytes32(json, ".closure.keyDigest"),
            "custody's reservation fold is the root's key digest"
        );

        r = _apply(json, 3);
        primary = abi.decode(r.data, (ClosureData));
        assertEq(primary.assignmentID, primaryID, "the second closure names the primary");
        assertEq(
            primary.exposureDigest, asg(primaryID).exposureDigest, "the root folded the primary's q"
        );
        assertTrue(asg(primaryID).closed, "the primary closes");

        r = _apply(json, 4);
        assertEq(
            abi.decode(r.data, (AckData)).resultID,
            vm.parseJsonBytes32(json, ".native.resultId"),
            "the Ack names the native result"
        );
        assertEq(
            custody.lastAckedAssignment(), nativeID, "custody acknowledges the native assignment"
        );
        assertEq(
            custody.session(vm.parseJsonBytes32(json, ".native.resultId")).state,
            2,
            "the native session is acked"
        );

        // The next native reservation, before the native assignment closes: VR's next repair round elects from the native committee.
        cursor = custody.recordCursor();
        _reserveNative(
            json,
            ".native",
            vm.parseJsonBytes32(json, ".next.resultId"),
            uint64(vm.parseJsonUint(json, ".next.attempt"))
        );
        assertEq(custody.recordCursor(), cursor, "the next reservation is not a record");
        assertEq(
            custody.lastAckedAssignment(),
            nativeID,
            "the next reservation's incumbent is the native assignment"
        );

        // The Boundary of the native assignment, then its closure.
        r = _apply(json, 5);
        assertTrue(r.kind == RecordKind.Boundary, "the native Ack is followed by its Boundary");
        BoundaryData memory nativeBoundary = abi.decode(r.data, (BoundaryData));
        assertEq(
            nativeBoundary.resultID,
            vm.parseJsonBytes32(json, ".native.resultId"),
            "the Boundary names the native result"
        );
        assertEq(
            nativeBoundary.installedRootEpoch, 3, "the native output is the handoff of root epoch 3"
        );
        assertEq(custody.lastAckedAssignment(), nativeID, "the Boundary changes no assignment");
        r = _apply(json, 6);
        native = abi.decode(r.data, (ClosureData));
        assertEq(
            native.assignmentID,
            vm.parseJsonBytes32(json, ".closure.assignmentId"),
            "the closure names the native assignment the file reports"
        );
        assertEq(native.hRound, vm.parseJsonUint(json, ".closure.hRound"), "the closure's H round");
        assertEq(
            native.hRecordID,
            vm.parseJsonBytes32(json, ".closure.hRecordId"),
            "the closure's H record"
        );
        assertEq(
            native.terminalRoot,
            vm.parseJsonBytes32(json, ".closure.terminalRoot"),
            "the closure's terminal root"
        );
        assertEq(
            native.exposureDigest,
            vm.parseJsonBytes32(json, ".closure.exposureDigest"),
            "the Go exposure digest is custody's"
        );
        assertEq(
            native.keyHistoryDigest,
            vm.parseJsonBytes32(json, ".closure.keyDigest"),
            "the Go key digest is custody's"
        );
        assertEq(
            native.exposureDigest,
            asg(nativeID).exposureDigest,
            "custody stored the root's exposure digest"
        );
        assertEq(
            native.keyHistoryDigest, asg(nativeID).keyDigest, "custody stored the root's key digest"
        );
        Asg memory a = asg(nativeID);
        assertTrue(a.closed, "the native assignment closes");
        assertEq(a.pClose, r.progress, "closed at the record's progress");
        assertEq(a.tClose, r.ucTime, "closed at the record's time");
        assertEq(custody.recordCursor(), 7, "the cursor is at the file's end");
        assertEq(custody.recordCursor(), roots.recordCount(), "every root record is applied");
    }

    /// @notice The file's history, end to end: the genesis and the primary close, custody's own native reservation matches the root's
    /// digests, the native assignment closes and the cursor advances, and the next native reservation succeeds.
    function test_nativeClosureIsCustodysNativeAssignment() public {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), FILE));
        (ClosureData memory genesis, ClosureData memory primary, ClosureData memory native) =
            _history(json);
        assertTrue(genesis.exposureDigest != bytes32(0), "the genesis closure carries a digest");
        assertTrue(
            primary.keyHistoryDigest != bytes32(0), "the primary closure carries a key digest"
        );
        assertEq(
            genesis.keyHistoryDigest,
            primary.keyHistoryDigest,
            "the primary keeps the genesis keys, so its key digest is the genesis one"
        );
        assertTrue(
            native.keyHistoryDigest != primary.keyHistoryDigest,
            "the native output froze three of the four keys"
        );
        assertEq(
            asg(nativeID).exposureDigest,
            native.exposureDigest,
            "the closed assignment holds the root's digest"
        );
    }

    /// @notice A one-byte change in the closure: custody refuses it (the digest it stored is the root's, and the change is not it).
    function test_oneByteClosureChangeIsRejected() public {
        string memory json = vm.readFile(string.concat(vm.projectRoot(), FILE));
        _history(json);

        // The file's closure of the native assignment, re-linked at the cursor (index 7, after the file's seven records) with one byte of
        // its exposure digest changed. The record is otherwise the root's, so only the digest can be what custody refuses.
        RootRecord memory bad = _record(json, 6);
        bad.index = 7;
        ClosureData memory c = abi.decode(bad.data, (ClosureData));
        c.exposureDigest = bytes32(uint256(c.exposureDigest) ^ 1);
        bad.data = abi.encode(c);
        bad.predecessor = custody.lastRecordID();
        bad.recordID = keccak256(
            abi.encode(bad.index, bad.predecessor, bad.kind, bad.progress, bad.ucTime, bad.data)
        );
        roots.pushRaw(bad);
        roots.setClock(bad.progress, bad.ucTime);
        vm.expectRevert(CustodyStorage.ClosureDigestMismatch.selector);
        custody.applyRootRecords(1);
    }
}
