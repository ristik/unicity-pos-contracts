// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;
import {ReservationFlow} from "./ReservationFixture.sol";

import {P85Flow} from "./P85Flow.sol";
import {ElectionPolicy, ElectionStorage} from "../../src/p85/ElectionPolicy.sol";
import {ElectionParams, Delegation, DelegationRequest} from "../../src/p85/P85Types.sol";

/// @notice The proof slots of a reserved and of a published result, and every word the root recomputes from a candidate's identity
/// records and possession proofs (bft-core evmassign.VerifyPrimary): the fixture bft-core must reproduce. Generated here, never
/// written by hand; the test fails when the committed fixture differs from what the contracts produce now. Regenerate with
/// P85_WRITE_FIXTURES=true.
contract PublicationFixtureTest is ReservationFlow {
    string internal constant FIXTURE = "/test/p85/fixtures/publication.json";
    address internal constant SYS = address(0xff00000000000000000000000000000000000001);
    bytes32 internal constant ORIGIN = keccak256("origin/1");

    function _electionParams() internal pure override returns (ElectionParams memory) {
        return ElectionParams({
            nMin: 2,
            nTarget: 10,
            nMax: 16,
            maxM: 4,
            distNum: 1,
            distDen: 4,
            cadenceRounds: 100_000,
            cadenceSeconds: 604_800
        });
    }

    function _u(uint256 v) internal pure returns (string memory) {
        return vm.toString(v);
    }

    function _lots(uint256[] memory lots) internal pure returns (string memory out) {
        out = "[";
        for (uint256 i; i < lots.length; ++i) {
            out = string.concat(out, i == 0 ? "" : ",", _u(lots[i]));
        }
        out = string.concat(out, "]");
    }

    /// @dev The identity records of an assignment, ascending, as the root's Identity carries them.
    function _identities(bytes32 assignmentID) internal returns (string memory out) {
        bytes32[] memory ids = custody.assignmentExposures(assignmentID);
        out = "[";
        for (uint256 i; i < ids.length; ++i) {
            Expo memory e = expo(ids[i]);
            (bytes memory evm,) = _evmKeyOf(e.id);
            out = string.concat(
                out,
                i == 0 ? "" : ",",
                '{"id":',
                _u(e.id),
                ',"generation":',
                _u(e.generation),
                ',"weight":',
                _u(e.weight),
                ',"rawWeight":',
                _u(e.rawWeight),
                ',"operatorPayee":"',
                vm.toString(e.operatorPayee),
                '","rootKey":"',
                vm.toString(compressed(rootPk(e.id - 1))),
                '","evmKey":"',
                vm.toString(evm),
                '","lotIds":',
                _lots(custody.exposureLots(ids[i])),
                "}"
            );
        }
        out = string.concat(out, "]");
    }

    function _slots(bytes32 resultID) internal returns (string memory) {
        vm.record();
        election.publication(resultID);
        (bytes32[] memory reads,) = vm.accesses(address(election));
        string memory slots = "[";
        string memory words = "[";
        for (uint256 i; i < reads.length; ++i) {
            bool seen;
            for (uint256 j; j < i; ++j) {
                if (reads[j] == reads[i]) seen = true;
            }
            if (seen) continue;
            string memory sep = bytes(slots).length == 1 ? "" : ",";
            slots = string.concat(slots, sep, '"', vm.toString(reads[i]), '"');
            words = string.concat(
                words, sep, '"', vm.toString(vm.load(address(election), reads[i])), '"'
            );
        }
        return string.concat('"slots":', slots, '],"words":', words, "]");
    }

    /// @dev One getter call on `target`, recorded: the slots it read and their words.
    function _read(string memory name, address target, bytes memory callData)
        internal
        returns (string memory)
    {
        vm.record();
        (bool ok,) = target.staticcall(callData);
        require(ok, "getter failed");
        (bytes32[] memory reads,) = vm.accesses(target);
        string memory slots = "[";
        string memory words = "[";
        uint256 n;
        for (uint256 i; i < reads.length; ++i) {
            bool seen;
            for (uint256 j; j < i; ++j) {
                if (reads[j] == reads[i]) seen = true;
            }
            if (seen) continue;
            string memory sep = n++ == 0 ? "" : ",";
            slots = string.concat(slots, sep, '"', vm.toString(reads[i]), '"');
            words = string.concat(words, sep, '"', vm.toString(vm.load(target, reads[i])), '"');
        }
        return string.concat('{"name":"', name, '","slots":', slots, '],"words":', words, "]}");
    }

    /// @dev The reads the root performs at P besides the publication itself: Election's pins, its open result and the result's words (a
    /// RejectResult proves the reservation progress, its assignment and predecessor from them, bft-core#857), and custody's registry
    /// pointer, session, assignment and last-acknowledged words.
    function _otherReads(bytes32 resultID, bytes32 assignmentID) internal returns (string memory) {
        return string.concat(
            '"electionReads":[',
            _read("network", address(election), abi.encodeCall(election.network, ())),
            ",",
            _read("custody", address(election), abi.encodeCall(election.custody, ())),
            ",",
            _read("roots", address(election), abi.encodeCall(election.roots, ())),
            ",",
            _read("openResult", address(election), abi.encodeCall(election.openResult, ())),
            ",",
            _read("result", address(election), abi.encodeCall(election.result, (resultID))),
            '],"custodyReads":[',
            _read("network", address(custody), abi.encodeCall(custody.network, ())),
            ",",
            _read("roots", address(custody), abi.encodeCall(custody.roots, ())),
            ",",
            _read("session", address(custody), abi.encodeCall(custody.session, (resultID))),
            ",",
            _read(
                "assignments", address(custody), abi.encodeCall(custody.assignments, (assignmentID))
            ),
            ",",
            _read(
                "lastAckedAssignment",
                address(custody),
                abi.encodeCall(custody.lastAckedAssignment, ())
            ),
            "]"
        );
    }

    /// @dev The same result after a member fell short of its committed weight and the loss was recorded.
    function _lostSlots(bytes32 resultID) internal returns (string memory) {
        bytes32 slot = bytes32(uint256(keccak256(abi.encode(lotOf(gid(1)), uint256(27)))) + 1); // lots[id] word 1: remaining
        vm.store(address(custody), slot, bytes32(uint256(vm.load(address(custody), slot)) - 1));
        require(election.reconcileCandidate(resultID), "the loss is recorded");
        return _slots(resultID);
    }

    function _pops(bytes32 resultID) internal returns (string memory out) {
        ElectionStorage.Frozen[] memory f = election.frozenMembers(resultID);
        out = "[";
        for (uint256 i; i < f.length; ++i) {
            bytes memory key = compressed(evmPk(f[i].id - 1));
            bytes32 d = election.popDigest(resultID, f[i].id, keccak256(key));
            out = string.concat(
                out,
                i == 0 ? "" : ",",
                '{"id":',
                _u(f[i].id),
                ',"evmKey":"',
                vm.toString(key),
                '","digest":"',
                vm.toString(d),
                '","signature":"',
                vm.toString(_sig(evmPk(f[i].id - 1), d)),
                '"}'
            );
        }
        out = string.concat(out, "]");
    }

    /// @dev One recorded read: the target, the calldata and what the module returned.
    function _call(address target, bytes memory callData) internal view returns (string memory) {
        (bool ok, bytes memory ret) = target.staticcall(callData);
        require(ok, "relayer read failed");
        return string.concat(
            '{"to":"',
            vm.toString(target),
            '","data":"',
            vm.toString(callData),
            '","ret":"',
            vm.toString(ret),
            '"}'
        );
    }

    /// @dev The read surface of bft-core's `posrelayer` builder (election and custody getters), recorded at the published state so a Go test
    /// can serve the builder from the real modules' answers. The builder may issue any subset; a call outside it fails the test.
    function _relayerReads(bytes32 resultID, ElectionStorage.Result memory r)
        internal
        view
        returns (string memory out)
    {
        out = string.concat(
            "[",
            _call(address(election), abi.encodeCall(election.openResult, ())),
            ",",
            _call(address(election), abi.encodeCall(election.result, (resultID))),
            ",",
            _call(address(election), abi.encodeCall(election.publication, (resultID))),
            ",",
            _call(address(election), abi.encodeCall(election.frozenMembers, (resultID)))
        );
        ElectionStorage.Frozen[] memory f = election.frozenMembers(resultID);
        for (uint256 i; i < f.length; ++i) {
            out = string.concat(
                out,
                ",",
                _call(address(election), abi.encodeCall(election.popHash, (resultID, f[i].id))),
                ",",
                _call(
                    address(election),
                    abi.encodeCall(election.delegation, (f[i].id, f[i].generation))
                )
            );
        }
        bytes32[2] memory assignmentIDs = [r.assignmentID, r.predecessor];
        for (uint256 a; a < 2; ++a) {
            out = string.concat(
                out,
                ",",
                _call(
                    address(custody),
                    abi.encodeCall(custody.assignmentExposures, (assignmentIDs[a]))
                )
            );
            bytes32[] memory eids = custody.assignmentExposures(assignmentIDs[a]);
            for (uint256 i; i < eids.length; ++i) {
                Expo memory e = expo(eids[i]);
                out = string.concat(
                    out,
                    ",",
                    _call(address(custody), abi.encodeCall(custody.exposures, (eids[i]))),
                    ",",
                    _call(address(custody), abi.encodeCall(custody.exposureLots, (eids[i])))
                );
                if (a == 1) {
                    out = string.concat(
                        out,
                        ",",
                        _call(
                            address(election),
                            abi.encodeCall(election.delegation, (e.id, e.generation))
                        )
                    );
                }
            }
        }
        out = string.concat(out, "]");
    }

    /// @dev The transactions of bft-core's relayer, as calldata: the possession-proof submission and finalization of the published result, and
    /// a joiner's onboarding (register, bond, admitDelegation). Signatures are RFC 6979 (vm.sign), so the Go tool's calldata is byte-identical.
    function _relayerWrites(bytes32 resultID, ElectionStorage.PoPInput[] memory inputs)
        internal
        returns (string memory)
    {
        uint256 j = N_GENESIS; // the first identity beyond the genesis committee
        address owner = vm.addr(ownerPk(j));
        address withdrawal = vm.addr(wdPk(j));
        bytes memory rootKey = compressed(rootPk(j));
        bytes32 rd = registerDigest(owner, withdrawal, rootKey, custody.registerNonce(owner));
        uint64 id = custody.nextStakingID() + 1;
        DelegationRequest memory r;
        r.id = id;
        r.generation = 1;
        r.binding = Delegation({
            rootNodeID: keccak256(bytes("r-joiner")),
            rootKey: rootKey,
            evmNodeID: keccak256(bytes("ev-joiner")),
            evmKey: compressed(evmPk(j)),
            operatorPayee: vm.addr(payeePk(j))
        });
        r.expiry = 1_000_000_000;
        bytes32 dd = election.delegationDigest(r);
        return string.concat(
            '{"submitPops":"',
            vm.toString(abi.encodeCall(election.submitAssignmentPoPs, (resultID, inputs))),
            '","finalize":"',
            vm.toString(abi.encodeCall(election.finalizeCandidate, (resultID))),
            '","joiner":{"id":',
            _u(id),
            ',"ownerKey":"',
            vm.toString(bytes32(ownerPk(j))),
            '","rootKey":"',
            vm.toString(bytes32(rootPk(j))),
            '","evmKey":"',
            vm.toString(bytes32(evmPk(j))),
            '","withdrawal":"',
            vm.toString(withdrawal),
            '","payee":"',
            vm.toString(vm.addr(payeePk(j))),
            '","rootNodeId":"r-joiner","evmNodeId":"ev-joiner","expiry":',
            _u(r.expiry),
            ',"registerDigest":"',
            vm.toString(rd),
            '","register":"',
            vm.toString(
                abi.encodeCall(custody.register, (rootKey, sign(rootPk(j), rd), withdrawal))
            ),
            '","bond":"',
            vm.toString(abi.encodeCall(custody.bond, (id))),
            '","delegationDigest":"',
            vm.toString(dd),
            '","admit":"',
            vm.toString(
                abi.encodeCall(
                    election.admitDelegation, (r, sign(ownerPk(j), dd), sign(evmPk(j), dd))
                )
            ),
            '"}}'
        );
    }

    function _sig(uint256 pk, bytes32 d) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, d);
        return abi.encodePacked(r, s, v);
    }

    function test_publicationIsTheSharedFixture() public {
        clock(100_000, 604_800);
        vm.prank(SYS);
        _reserveFixture(ORIGIN);
        bytes32 resultID = election.openResult();
        ElectionStorage.Result memory r = election.result(resultID);

        string memory reserved = _slots(resultID);
        // the same reservation marked lost before any publication (a RejectResult closes it at once, bft-core#857)
        uint256 beforeLoss = vm.snapshotState();
        string memory reservedLost = _lostSlots(resultID);
        vm.revertToState(beforeLoss);
        string memory pops = _pops(resultID);
        ElectionStorage.PoPInput[] memory inputs =
            new ElectionStorage.PoPInput[](election.frozenMembers(resultID).length);
        for (uint256 i; i < inputs.length; ++i) {
            bytes memory key = compressed(evmPk(i));
            inputs[i] = ElectionStorage.PoPInput(
                gid(i), key, _sig(evmPk(i), election.popDigest(resultID, gid(i), keccak256(key)))
            );
        }
        election.submitAssignmentPoPs(resultID, inputs);
        election.finalizeCandidate(resultID);
        ElectionStorage.Publication memory p = election.publication(resultID);
        Asg memory a = asg(r.assignmentID);
        string memory relayerReads = _relayerReads(resultID, r);
        string memory relayerWrites = _relayerWrites(resultID, inputs);

        string memory head = string.concat(
            '{"format":"UNICITY_P85_PUBLICATION/v1","deployment":{"networkWord":"',
            vm.toString(NETWORK),
            '","chainId":',
            _u(block.chainid),
            ',"custody":"',
            vm.toString(address(custody)),
            '","election":"',
            vm.toString(address(election)),
            '"},"resultId":"',
            vm.toString(resultID),
            '","assignmentId":"',
            vm.toString(r.assignmentID),
            '","incumbentAssignmentId":"',
            vm.toString(r.predecessor),
            '","attempt":',
            _u(r.attempt),
            ',"snapshotDigest":"',
            vm.toString(r.snapshotDigest),
            '"'
        );
        string memory body = string.concat(
            ',"identities":',
            _identities(r.assignmentID),
            ',"incumbentIdentities":',
            _identities(r.predecessor),
            ',"pops":',
            pops,
            ',"expected":{"exposureDigest":"',
            vm.toString(a.exposureDigest),
            '","keyDigest":"',
            vm.toString(a.keyDigest),
            '","popSetDigest":"',
            vm.toString(p.popSetDigest),
            '","primaryHash":"',
            vm.toString(p.primaryHash),
            '","kCommit":"',
            vm.toString(p.kCommit),
            '","policyDigest":"',
            vm.toString(p.policyDigest),
            '","contractsDigest":"',
            vm.toString(p.contractsDigest),
            '","incumbentExposureDigest":"',
            vm.toString(p.incumbentExposureDigest),
            '","incumbentKeyDigest":"',
            vm.toString(p.incumbentKeyDigest),
            '"},"reserved":{',
            reserved,
            '},"reservedLost":{',
            reservedLost,
            '},"published":{',
            _slots(resultID),
            "},",
            _otherReads(resultID, r.assignmentID),
            ',"relayerReads":',
            relayerReads,
            ',"relayerWrites":',
            relayerWrites,
            ',"lost":{',
            _lostSlots(resultID),
            "}}\n"
        );
        string memory json = string.concat(head, body);
        string memory path = string.concat(vm.projectRoot(), FIXTURE);
        if (vm.envOr("P85_WRITE_FIXTURES", false)) vm.writeFile(path, json);
        assertEq(
            vm.readFile(path),
            json,
            "the committed publication fixture is stale; regenerate with P85_WRITE_FIXTURES=true"
        );
    }
}
