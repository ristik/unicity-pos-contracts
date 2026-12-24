// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.37;

import "./QualityBase.sol";
import {EvidenceCodec} from "../../../src/p85/quality/EvidenceCodec.sol";

contract QualityEvidenceTest is QualityBase {
    function scope(uint256 n, uint64 observed) private pure returns (EvidenceCodec.Scope memory s) {
        Input memory x = sample(n, n, false);
        s = EvidenceCodec.Scope(1, 1, observed, bytes32(n), x.p, x.old);
    }

    function readPair(
        bytes calldata pair,
        bytes32 digest,
        uint256 prior,
        uint256 n,
        uint64 observed,
        bool initial
    ) external pure returns (QualityEvidence memory) {
        EvidenceCodec.Scope memory active = scope(n, observed);
        if (initial) return EvidenceCodec.genesis(pair, digest, active);
        return EvidenceCodec.current(pair, digest, scope(prior, 0), active);
    }

    function record(uint8 n, uint64 observed, bool wide) private pure returns (bytes memory) {
        bytes memory b = abi.encodePacked(
            uint8(1),
            uint64(1),
            uint64(1),
            observed,
            bytes32(uint256(n)),
            n,
            uint16(0),
            uint64(0),
            uint16(0)
        );
        for (uint256 i; i < n; ++i) {
            b = bytes.concat(
                b, hex"00000000000100010001000000000000", observed == 0 ? bytes2(0) : bytes2(0x0400)
            );
        }
        bytes memory head = hex"88";
        for (uint256 i; i < 7; ++i) {
            head = bytes.concat(head, wide ? bytes(hex"1bffffffffffffffff") : bytes(hex"00"));
        }
        return bytes.concat(head, n == 4 ? bytes(hex"588e") : bytes(hex"590166"), b);
    }

    function pairFor(bytes memory a, bytes memory b) private pure returns (bytes memory, bytes32) {
        return (abi.encodePacked(uint16(a.length), a, b), sha256(bytes.concat(a, b)));
    }

    function test_pairLengthsGenesisAndRotation() public view {
        bytes memory a = record(4, 0, false);
        (bytes memory pair, bytes32 digest) = pairFor(a, a);
        assertEq(pair.length, 306);
        QualityEvidence memory e = this.readPair(pair, digest, 4, 4, 0, true);
        assertEq(e.rows[3].upperDen, 1);
        assertEq(e.statHash, digest);
        bytes memory b = record(16, 99, true);
        (pair, digest) = pairFor(a, b);
        e = this.readPair(pair, digest, 4, 16, 99, false);
        assertEq(e.rows[15].evmTurns, 4);
        assertEq(e.samples, 0);
        (pair, digest) = pairFor(record(16, 0, true), b);
        assertEq(pair.length, 852);
        assertEq(this.readPair(pair, digest, 16, 16, 99, false).n, 16);
    }

    function test_strictEncodingAndContext() public {
        bytes memory a = record(4, 0, false);
        (bytes memory pair, bytes32 digest) = pairFor(a, a);
        bytes32 wrong = sha256(pair);
        vm.expectRevert(InvalidEvidence.selector);
        this.readPair(pair, wrong, 4, 4, 0, true);
        vm.expectRevert(InvalidEvidence.selector);
        this.readPair(pair, digest, 4, 4, 1, false);
        vm.expectRevert(InvalidEvidence.selector);
        this.readPair(bytes.concat(pair, hex"00"), digest, 4, 4, 0, true);
        pair[1] = 0x97;
        vm.expectRevert(InvalidEvidence.selector);
        this.readPair(pair, digest, 4, 4, 0, true);
        bytes memory b = bytes.concat(hex"881800", this.tail(a));
        (pair, digest) = pairFor(b, a);
        vm.expectRevert(InvalidEvidence.selector);
        this.readPair(pair, digest, 4, 4, 0, false);
        a[1] = 0x01;
        (pair, digest) = pairFor(a, a);
        vm.expectRevert(InvalidEvidence.selector);
        this.readPair(pair, digest, 4, 4, 0, true);
        a[1] = 0x00;
        for (uint256 i; i < 6; ++i) {
            b = record(4, 0, false);
            uint8[6] memory indices = [10, 18, 26, 35, 85, 96]; // profile, epochs, assignment, denominator, EVM turns
            b[indices[i]] = 0x02;
            (pair, digest) = pairFor(a, b);
            vm.expectRevert(InvalidEvidence.selector);
            this.readPair(pair, digest, 4, 4, 0, false);
        }
    }

    function tail(bytes calldata data) external pure returns (bytes memory) {
        return data[2:];
    }

    function test_countsAndFractionsFailClosed() public {
        Input memory x = sample(4, 4, false);
        x.e.samples = 1;
        x.e.collectorWeight = 1;
        for (uint256 i; i < 4; ++i) {
            x.e.rows[i] = QualityRow(1, 0, 1, 1, 1, 0, 0, 0, 0, 0);
        }
        vm.expectRevert(InvalidEvidence.selector);
        choose(x);
        x.e.samples = 4;
        x.e.collectorWeight = 0;
        for (uint256 i; i < 4; ++i) {
            x.e.rows[i].inclusions = 0;
        }
        vm.expectRevert(InvalidEvidence.selector);
        choose(x);
        x = sample(4, 4, false);
        x.e.rows[0].lowerNum = x.e.rows[0].lowerDen = 2;
        vm.expectRevert(InvalidEvidence.selector);
        choose(x);
        x.e.rows[0].lowerNum = x.e.rows[0].lowerDen = 1;
        x.e.rows[0].nextCollectorWeight = 1;
        vm.expectRevert(InvalidEvidence.selector);
        choose(x);
    }

    function test_rejectGateMismatchAndTrailingABI() public {
        Input memory x = sample(4, 4, false);
        bytes memory valid = abi.encodeCall(
            engine.select, (x.p, x.old, x.q, x.gate, x.e.origin, x.e, false, 0, 0, x.q.excluded, 0)
        );
        (bool ok,) = address(engine).staticcall(bytes.concat(valid, hex"00"));
        assertFalse(ok);
        x.gate.trHash = bytes32("foreign");
        vm.expectRevert(InvalidEvidence.selector);
        choose(x);
        x.gate.trHash = x.e.trHash;
        x.gate.required = false;
        vm.expectRevert(InvalidEvidence.selector);
        choose(x);
        x.gate.required = true;
        x.p.emergencyMin.rounds--;
        vm.expectRevert(InvalidPolicy.selector);
        choose(x);
    }
}
